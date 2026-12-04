// Copyright IBM Corp. 2016, 2025
// SPDX-License-Identifier: BUSL-1.1

// Package escrow implements generation-aware, threshold-based custody for
// Vault master keys. The escrow state is persisted through physical.Backend,
// so it does not depend on any particular storage implementation.
//
// Shard material is never written to storage. The persisted table contains
// only the key generation, shard index, holder, and a checksum binding those
// values to the shard material and the master key commitment. Holders retain
// their shards and submit them when Vault needs to be unsealed.
package escrow

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/hashicorp/vault/sdk/physical"
	"github.com/hashicorp/vault/shamir"
)

const (
	// StatePath is the physical storage key that contains the escrow table.
	// It deliberately lives outside the security barrier because it must be
	// readable while Vault is sealed.
	StatePath = "core/master-key-escrow"

	stateVersion = 1

	// MaxShares mirrors Shamir's maximum number of parts.
	MaxShares = 255

	maxConsumedAttempts = 4096
)

var (
	ErrNotInitialized     = errors.New("master key escrow is not initialized")
	ErrAlreadyInitialized = errors.New("master key escrow is already initialized")
	ErrInsufficientShards = errors.New("not enough escrow shards to meet the threshold")
	ErrDuplicateShard     = errors.New("duplicate shard submission")
	ErrReplayedShard      = errors.New("escrow shard has already been consumed")
	ErrStaleGeneration    = errors.New("escrow shard belongs to a stale key generation")
	ErrInvalidShard       = errors.New("escrow shard failed validation")
	ErrAttemptNotFound    = errors.New("unseal attempt not found")
	ErrRotationInProgress = errors.New("master key escrow rotation is already in progress")
	ErrNoRotation         = errors.New("master key escrow rotation is not in progress")
	ErrMasterKeyMismatch  = errors.New("escrow shards reconstructed a different master key")
)

// ShardRecord is one row of the escrow table.
//
// The tuple (KeyGeneration, ShardIndex, Holder) identifies a shard. Checksum
// binds that tuple, the shard material, and the master key commitment.
type ShardRecord struct {
	KeyGeneration uint64     `json:"key_generation"`
	ShardIndex    uint8      `json:"shard_index"`
	Holder        string     `json:"holder"`
	Checksum      []byte     `json:"checksum"`
	ConsumedAt    *time.Time `json:"consumed_at,omitempty"`
}

// Table is the active generation of the escrow table.
type Table struct {
	KeyGeneration       uint64        `json:"key_generation"`
	Threshold           int           `json:"threshold"`
	TotalShares         int           `json:"total_shares"`
	MasterKeyCommitment []byte        `json:"master_key_commitment"`
	Rows                []ShardRecord `json:"rows"`
	CreatedAt           time.Time     `json:"created_at"`
}

// ShardTable is an explicit alias for the escrow table.
type ShardTable = Table

// ShardTableRow is an explicit alias for one escrow table row.
type ShardTableRow = ShardRecord

// Shard is one holder's escrow shard along with the metadata needed to
// validate it.
type Shard struct {
	KeyGeneration uint64 `json:"key_generation"`
	ShardIndex    uint8  `json:"shard_index"`
	Holder        string `json:"holder"`
	Data          []byte `json:"data"`
}

// UnsealAttempt identifies an in-memory unseal operation. Attempts pin the
// active key generation and can be completed at most once.
type UnsealAttempt struct {
	ID            string `json:"id"`
	KeyGeneration uint64 `json:"key_generation"`
	Threshold     int    `json:"threshold"`
}

// UnsealResult is returned after each shard submission. MasterKey is only
// populated when Complete is true.
type UnsealResult struct {
	AttemptID     string `json:"attempt_id"`
	KeyGeneration uint64 `json:"key_generation"`
	Received      int    `json:"received"`
	Threshold     int    `json:"threshold"`
	Complete      bool   `json:"complete"`
	MasterKey     []byte `json:"-"`
}

// Status describes the active and, when present, pending generation.
type Status struct {
	KeyGeneration      uint64 `json:"key_generation"`
	Threshold          int    `json:"threshold"`
	TotalShares        int    `json:"total_shares"`
	RotationInProgress bool   `json:"rotation_in_progress"`
	PendingGeneration  uint64 `json:"pending_generation,omitempty"`
	PendingThreshold   int    `json:"pending_threshold,omitempty"`
	PendingTotalShares int    `json:"pending_total_shares,omitempty"`
}

type keyGeneration struct {
	KeyGeneration       uint64        `json:"key_generation"`
	Threshold           int           `json:"threshold"`
	TotalShares         int           `json:"total_shares"`
	MasterKeyCommitment []byte        `json:"master_key_commitment"`
	Rows                []ShardRecord `json:"rows"`
	CreatedAt           time.Time     `json:"created_at"`

	rowIndexes map[uint8]int `json:"-"`
}

type persistedState struct {
	Version int            `json:"version"`
	Active  *keyGeneration `json:"active,omitempty"`
	Pending *keyGeneration `json:"pending,omitempty"`
}

type unsealAttempt struct {
	generation  uint64
	threshold   int
	commitment  []byte
	shards      map[uint8][]byte
	usedHolders map[string]uint8
	received    int
}

// Escrow manages master key shards using a physical.Backend for durable
// state. Escrow only needs Get and Put, so it works with every Vault storage
// backend.
type Escrow struct {
	storage physical.Backend

	mu               sync.RWMutex
	state            *persistedState
	attempts         map[string]*unsealAttempt
	consumedAttempts map[string]struct{}
	consumedOrder    []string
	now              func() time.Time
}

// New creates an escrow manager. State is loaded lazily by Initialize,
// Refresh, or any operation that needs the current table.
func New(storage physical.Backend) *Escrow {
	return &Escrow{
		storage:          storage,
		attempts:         make(map[string]*unsealAttempt),
		consumedAttempts: make(map[string]struct{}),
		now:              time.Now,
	}
}

// NewWithContext creates an escrow manager and eagerly loads any existing
// state from storage.
func NewWithContext(ctx context.Context, storage physical.Backend) (*Escrow, error) {
	e := New(storage)
	if err := e.Refresh(ctx); err != nil {
		return nil, err
	}
	return e, nil
}

// NewEscrow is an alias for New.
func NewEscrow(storage physical.Backend) *Escrow {
	return New(storage)
}

// Refresh reloads the escrow state from storage. It is useful after another
// node has created or rotated the escrow table.
func (e *Escrow) Refresh(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.loadLocked(ctx)
}

// Initialize splits masterKey into threshold escrow shards and makes the
// resulting generation active. Holders must be unique and non-empty. Shard
// material is returned to the caller and is never persisted.
func (e *Escrow) Initialize(ctx context.Context, masterKey []byte, holders []string, threshold int) ([]Shard, error) {
	if err := validateInputs(masterKey, holders, threshold); err != nil {
		return nil, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.loadLocked(ctx); err != nil {
		return nil, err
	}
	if e.state.Active != nil || e.state.Pending != nil {
		return nil, ErrAlreadyInitialized
	}

	commitment := masterKeyCommitment(masterKey)
	generation, shards, err := generateGeneration(1, masterKey, commitment, holders, threshold, e.now().UTC())
	if err != nil {
		return nil, err
	}

	next := &persistedState{
		Version: stateVersion,
		Active:  generation,
	}
	if err := e.persistLocked(ctx, next); err != nil {
		return nil, err
	}
	e.state = next
	return shards, nil
}

// BeginRotation creates a new generation without activating it. The current
// generation remains usable for unsealing until CommitRotation is called.
func (e *Escrow) BeginRotation(ctx context.Context, masterKey []byte, holders []string, threshold int) ([]Shard, error) {
	if err := validateInputs(masterKey, holders, threshold); err != nil {
		return nil, err
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.loadLocked(ctx); err != nil {
		return nil, err
	}
	if e.state.Active == nil {
		return nil, ErrNotInitialized
	}
	if e.state.Pending != nil {
		return nil, ErrRotationInProgress
	}
	if !equalChecksum(masterKeyCommitment(masterKey), e.state.Active.MasterKeyCommitment) {
		return nil, ErrMasterKeyMismatch
	}
	if e.state.Active.KeyGeneration == ^uint64(0) {
		return nil, fmt.Errorf("master key escrow generation exhausted")
	}

	nextGeneration := e.state.Active.KeyGeneration + 1
	generation, shards, err := generateGeneration(
		nextGeneration,
		masterKey,
		e.state.Active.MasterKeyCommitment,
		holders,
		threshold,
		e.now().UTC(),
	)
	if err != nil {
		return nil, err
	}

	e.state.Pending = generation
	if err := e.persistLocked(ctx, e.state); err != nil {
		e.state.Pending = nil
		return nil, err
	}
	return shards, nil
}

// CommitRotation atomically switches unsealing to the pending generation.
// Attempts pinned to the previous generation immediately become stale.
func (e *Escrow) CommitRotation(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.loadLocked(ctx); err != nil {
		return err
	}
	if e.state.Pending == nil {
		return ErrNoRotation
	}

	previousActive := e.state.Active
	previousPending := e.state.Pending
	e.state.Active = e.state.Pending
	e.state.Pending = nil
	if err := e.persistLocked(ctx, e.state); err != nil {
		e.state.Active = previousActive
		e.state.Pending = previousPending
		return err
	}

	return nil
}

// AbortRotation discards the pending generation and keeps the active
// generation unchanged.
func (e *Escrow) AbortRotation(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.loadLocked(ctx); err != nil {
		return err
	}
	if e.state.Pending == nil {
		return ErrNoRotation
	}

	previousPending := e.state.Pending
	e.state.Pending = nil
	if err := e.persistLocked(ctx, e.state); err != nil {
		e.state.Pending = previousPending
		return err
	}
	return nil
}

// Rotate creates and commits a new shard generation in one operation. For a
// threshold adjustment that must leave the old generation usable while new
// shards are distributed, use BeginRotation followed by CommitRotation.
func (e *Escrow) Rotate(ctx context.Context, masterKey []byte, holders []string, threshold int) ([]Shard, error) {
	shards, err := e.BeginRotation(ctx, masterKey, holders, threshold)
	if err != nil {
		return nil, err
	}
	if err := e.CommitRotation(ctx); err != nil {
		return nil, err
	}
	return shards, nil
}

// Table returns a defensive copy of the active escrow table.
func (e *Escrow) Table(ctx context.Context) (*Table, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.loadLocked(ctx); err != nil {
		return nil, err
	}
	if e.state.Active == nil {
		return nil, ErrNotInitialized
	}
	return tableFromGeneration(e.state.Active), nil
}

// PendingTable returns a defensive copy of the pending escrow table, or nil
// when no rotation is in progress.
func (e *Escrow) PendingTable(ctx context.Context) (*Table, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.loadLocked(ctx); err != nil {
		return nil, err
	}
	if e.state.Pending == nil {
		return nil, nil
	}
	return tableFromGeneration(e.state.Pending), nil
}

// Status returns the active generation and whether a rotation is pending.
func (e *Escrow) Status(ctx context.Context) (*Status, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.loadLocked(ctx); err != nil {
		return nil, err
	}
	if e.state.Active == nil {
		return nil, ErrNotInitialized
	}

	status := &Status{
		KeyGeneration: e.state.Active.KeyGeneration,
		Threshold:     e.state.Active.Threshold,
		TotalShares:   e.state.Active.TotalShares,
	}
	if e.state.Pending != nil {
		status.RotationInProgress = true
		status.PendingGeneration = e.state.Pending.KeyGeneration
		status.PendingThreshold = e.state.Pending.Threshold
		status.PendingTotalShares = e.state.Pending.TotalShares
	}
	return status, nil
}

// BeginUnseal starts a one-shot shard collection attempt pinned to the
// current active generation.
func (e *Escrow) BeginUnseal(ctx context.Context) (*UnsealAttempt, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.loadLocked(ctx); err != nil {
		return nil, err
	}
	if e.state.Active == nil {
		return nil, ErrNotInitialized
	}

	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return nil, fmt.Errorf("failed to generate unseal attempt ID: %w", err)
	}
	id := hex.EncodeToString(idBytes)

	attempt := &unsealAttempt{
		generation:  e.state.Active.KeyGeneration,
		threshold:   e.state.Active.Threshold,
		commitment:  cloneBytes(e.state.Active.MasterKeyCommitment),
		shards:      make(map[uint8][]byte),
		usedHolders: make(map[string]uint8),
	}
	e.attempts[id] = attempt

	return &UnsealAttempt{
		ID:            id,
		KeyGeneration: attempt.generation,
		Threshold:     attempt.threshold,
	}, nil
}

// SubmitShard validates and records one shard submission. An incomplete
// submission returns a non-nil result with Complete set to false and no
// error. A completed attempt returns the reconstructed master key exactly
// once and marks the contributing table rows as consumed.
func (e *Escrow) SubmitShard(ctx context.Context, attemptID string, shard Shard) (*UnsealResult, error) {
	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.loadLocked(ctx); err != nil {
		return nil, err
	}

	attempt, ok := e.attempts[attemptID]
	if !ok {
		if _, consumed := e.consumedAttempts[attemptID]; consumed {
			return nil, ErrReplayedShard
		}
		return nil, ErrAttemptNotFound
	}
	if e.state.Active == nil {
		return nil, ErrNotInitialized
	}
	if attempt.generation != e.state.Active.KeyGeneration ||
		shard.KeyGeneration != e.state.Active.KeyGeneration {
		delete(e.attempts, attemptID)
		return nil, ErrStaleGeneration
	}

	rowIndex, ok := e.state.Active.rowIndexes[shard.ShardIndex]
	if !ok {
		return nil, fmt.Errorf("%w: unknown shard index %d", ErrInvalidShard, shard.ShardIndex)
	}
	record := e.state.Active.Rows[rowIndex]
	if record.KeyGeneration != shard.KeyGeneration || record.Holder != shard.Holder {
		return nil, fmt.Errorf("%w: shard metadata does not match table", ErrInvalidShard)
	}

	if _, duplicate := attempt.shards[shard.ShardIndex]; duplicate {
		return nil, fmt.Errorf("%w: shard index %d", ErrDuplicateShard, shard.ShardIndex)
	}
	if previousIndex, duplicateHolder := attempt.usedHolders[shard.Holder]; duplicateHolder {
		return nil, fmt.Errorf("%w: holder %q already supplied shard %d", ErrDuplicateShard, shard.Holder, previousIndex)
	}
	if record.ConsumedAt != nil {
		return nil, fmt.Errorf("%w: generation %d shard %d", ErrReplayedShard, record.KeyGeneration, record.ShardIndex)
	}
	if !validateRecordChecksum(record, shard, e.state.Active.MasterKeyCommitment) {
		return nil, fmt.Errorf("%w: checksum mismatch", ErrInvalidShard)
	}

	attempt.shards[shard.ShardIndex] = cloneBytes(shard.Data)
	attempt.usedHolders[shard.Holder] = shard.ShardIndex
	attempt.received++

	result := &UnsealResult{
		AttemptID:     attemptID,
		KeyGeneration: attempt.generation,
		Received:      attempt.received,
		Threshold:     attempt.threshold,
	}
	if attempt.received < attempt.threshold {
		return result, nil
	}

	parts := make([][]byte, 0, attempt.received)
	usedIndexes := make([]uint8, 0, attempt.received)
	for index, data := range attempt.shards {
		parts = append(parts, data)
		usedIndexes = append(usedIndexes, index)
	}
	combined, err := shamir.Combine(parts)
	if err != nil {
		return nil, fmt.Errorf("failed to combine escrow shards: %w", err)
	}
	defer wipe(combined)

	if !equalChecksum(masterKeyCommitment(combined), attempt.commitment) {
		return nil, ErrMasterKeyMismatch
	}

	now := e.now().UTC()
	previousConsumed := make(map[int]*time.Time, len(usedIndexes))
	for _, index := range usedIndexes {
		rowIndex := e.state.Active.rowIndexes[index]
		previousConsumed[rowIndex] = e.state.Active.Rows[rowIndex].ConsumedAt
		consumed := now
		e.state.Active.Rows[rowIndex].ConsumedAt = &consumed
	}
	if err := e.persistLocked(ctx, e.state); err != nil {
		for rowIndex, previous := range previousConsumed {
			e.state.Active.Rows[rowIndex].ConsumedAt = previous
		}
		delete(e.attempts, attemptID)
		return nil, fmt.Errorf("failed to persist consumed escrow shards: %w", err)
	}

	delete(e.attempts, attemptID)
	e.markAttemptConsumedLocked(attemptID)
	result.Complete = true
	result.MasterKey = cloneBytes(combined)
	return result, nil
}

// AbortUnseal discards an unfinished attempt. Its shards remain unconsumed
// and may be submitted through a new attempt.
func (e *Escrow) AbortUnseal(attemptID string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	delete(e.attempts, attemptID)
}

func (e *Escrow) markAttemptConsumedLocked(attemptID string) {
	if _, exists := e.consumedAttempts[attemptID]; exists {
		return
	}
	for len(e.consumedOrder) >= maxConsumedAttempts {
		oldest := e.consumedOrder[0]
		e.consumedOrder = e.consumedOrder[1:]
		delete(e.consumedAttempts, oldest)
	}
	e.consumedAttempts[attemptID] = struct{}{}
	e.consumedOrder = append(e.consumedOrder, attemptID)
}

// Unseal is a convenience method that submits all provided shards to a fresh
// attempt and returns the master key. It returns ErrInsufficientShards when
// fewer than the active threshold valid shards are available.
func (e *Escrow) Unseal(ctx context.Context, shards []Shard) ([]byte, error) {
	attempt, err := e.BeginUnseal(ctx)
	if err != nil {
		return nil, err
	}

	var result *UnsealResult
	for _, shard := range shards {
		result, err = e.SubmitShard(ctx, attempt.ID, shard)
		if err != nil {
			e.AbortUnseal(attempt.ID)
			return nil, err
		}
		if result.Complete {
			break
		}
	}
	if result == nil || !result.Complete {
		e.AbortUnseal(attempt.ID)
		received := 0
		if result != nil {
			received = result.Received
		}
		return nil, fmt.Errorf("%w: received %d of %d", ErrInsufficientShards, received, attempt.Threshold)
	}
	return result.MasterKey, nil
}

// ValidateShard performs validation against the cached active table. The
// state is loaded from storage once if this manager has not loaded it yet;
// after that, validation performs no storage I/O. Call Refresh after external
// changes.
func (e *Escrow) ValidateShard(shard Shard) error {
	e.mu.RLock()
	if e.state == nil {
		e.mu.RUnlock()
		e.mu.Lock()
		if e.state == nil {
			if err := e.loadLocked(context.Background()); err != nil {
				e.mu.Unlock()
				return err
			}
		}
		e.mu.Unlock()
		e.mu.RLock()
	}
	defer e.mu.RUnlock()

	if e.state == nil || e.state.Active == nil {
		return ErrNotInitialized
	}
	active := e.state.Active
	if shard.KeyGeneration != active.KeyGeneration {
		return ErrStaleGeneration
	}

	rowIndex, ok := active.rowIndexes[shard.ShardIndex]
	if !ok {
		return ErrInvalidShard
	}
	record := active.Rows[rowIndex]
	if record.KeyGeneration != shard.KeyGeneration || record.Holder != shard.Holder {
		return ErrInvalidShard
	}
	if record.ConsumedAt != nil {
		return ErrReplayedShard
	}
	if !validateRecordChecksum(record, shard, active.MasterKeyCommitment) {
		return ErrInvalidShard
	}
	return nil
}

func (e *Escrow) loadLocked(ctx context.Context) error {
	if e.storage == nil {
		return fmt.Errorf("master key escrow storage backend is nil")
	}
	entry, err := e.storage.Get(ctx, StatePath)
	if err != nil {
		return fmt.Errorf("failed to read master key escrow state: %w", err)
	}
	if entry == nil || len(entry.Value) == 0 {
		e.state = &persistedState{Version: stateVersion}
		return nil
	}

	var state persistedState
	if err := json.Unmarshal(entry.Value, &state); err != nil {
		return fmt.Errorf("failed to decode master key escrow state: %w", err)
	}
	if state.Version != stateVersion {
		return fmt.Errorf("unsupported master key escrow state version %d", state.Version)
	}
	if state.Active != nil {
		if err := state.Active.prepare(); err != nil {
			return fmt.Errorf("invalid active escrow generation: %w", err)
		}
	}
	if state.Pending != nil {
		if err := state.Pending.prepare(); err != nil {
			return fmt.Errorf("invalid pending escrow generation: %w", err)
		}
	}
	e.state = &state
	return nil
}

func (e *Escrow) persistLocked(ctx context.Context, state *persistedState) error {
	value, err := json.Marshal(state)
	if err != nil {
		return fmt.Errorf("failed to encode master key escrow state: %w", err)
	}
	return e.storage.Put(ctx, &physical.Entry{
		Key:   StatePath,
		Value: value,
	})
}

func generateGeneration(
	generation uint64,
	masterKey, commitment []byte,
	holders []string,
	threshold int,
	created time.Time,
) (*keyGeneration, []Shard, error) {
	parts, err := shamir.Split(masterKey, len(holders), threshold)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to split master key: %w", err)
	}

	gen := &keyGeneration{
		KeyGeneration:       generation,
		Threshold:           threshold,
		TotalShares:         len(holders),
		MasterKeyCommitment: cloneBytes(commitment),
		Rows:                make([]ShardRecord, 0, len(holders)),
		CreatedAt:           created,
	}
	shards := make([]Shard, 0, len(holders))
	for i, part := range parts {
		shard := Shard{
			KeyGeneration: generation,
			ShardIndex:    uint8(i + 1),
			Holder:        holders[i],
			Data:          part,
		}
		shards = append(shards, shard)
		checksum := recordChecksum(shard, commitment)
		gen.Rows = append(gen.Rows, ShardRecord{
			KeyGeneration: generation,
			ShardIndex:    shard.ShardIndex,
			Holder:        holders[i],
			Checksum:      checksum[:],
		})
	}
	if err := gen.prepare(); err != nil {
		return nil, nil, err
	}
	return gen, shards, nil
}

func (g *keyGeneration) prepare() error {
	if g.KeyGeneration == 0 {
		return errors.New("generation must be non-zero")
	}
	if g.Threshold < 2 || g.Threshold > MaxShares {
		return fmt.Errorf("threshold must be between 2 and %d", MaxShares)
	}
	if g.TotalShares < g.Threshold || g.TotalShares > MaxShares {
		return fmt.Errorf("total shares must be between threshold and %d", MaxShares)
	}
	if len(g.Rows) != g.TotalShares {
		return fmt.Errorf("table has %d rows, expected %d", len(g.Rows), g.TotalShares)
	}
	if len(g.MasterKeyCommitment) != sha256.Size {
		return errors.New("invalid master key commitment")
	}

	g.rowIndexes = make(map[uint8]int, len(g.Rows))
	holders := make(map[string]struct{}, len(g.Rows))
	for i := range g.Rows {
		row := &g.Rows[i]
		if row.KeyGeneration != g.KeyGeneration {
			return fmt.Errorf("row %d has generation %d, expected %d", i, row.KeyGeneration, g.KeyGeneration)
		}
		if row.ShardIndex == 0 {
			return fmt.Errorf("row %d has invalid shard index 0", i)
		}
		if int(row.ShardIndex) > g.TotalShares {
			return fmt.Errorf("row %d shard index %d exceeds total shares %d", i, row.ShardIndex, g.TotalShares)
		}
		if row.Holder == "" {
			return fmt.Errorf("row %d has an empty holder", i)
		}
		if len(row.Checksum) != sha256.Size {
			return fmt.Errorf("row %d has an invalid checksum length", i)
		}
		if _, exists := g.rowIndexes[row.ShardIndex]; exists {
			return fmt.Errorf("duplicate shard index %d", row.ShardIndex)
		}
		if _, exists := holders[row.Holder]; exists {
			return fmt.Errorf("duplicate holder %q", row.Holder)
		}
		g.rowIndexes[row.ShardIndex] = i
		holders[row.Holder] = struct{}{}
	}
	return nil
}

func tableFromGeneration(gen *keyGeneration) *Table {
	rows := make([]ShardRecord, len(gen.Rows))
	for i := range gen.Rows {
		rows[i] = cloneRecord(gen.Rows[i])
	}
	return &Table{
		KeyGeneration:       gen.KeyGeneration,
		Threshold:           gen.Threshold,
		TotalShares:         gen.TotalShares,
		MasterKeyCommitment: cloneBytes(gen.MasterKeyCommitment),
		Rows:                rows,
		CreatedAt:           gen.CreatedAt,
	}
}

func validateInputs(masterKey []byte, holders []string, threshold int) error {
	if len(masterKey) == 0 {
		return errors.New("master key must not be empty")
	}
	if len(holders) < 2 || len(holders) > MaxShares {
		return fmt.Errorf("shard holders must be between 2 and %d", MaxShares)
	}
	if threshold < 2 || threshold > MaxShares {
		return fmt.Errorf("threshold must be between 2 and %d", MaxShares)
	}
	if threshold > len(holders) {
		return fmt.Errorf("threshold %d exceeds shard count %d", threshold, len(holders))
	}

	seen := make(map[string]struct{}, len(holders))
	for i, holder := range holders {
		if holder == "" {
			return fmt.Errorf("holder at index %d is empty", i)
		}
		if _, exists := seen[holder]; exists {
			return fmt.Errorf("holder %q is duplicated", holder)
		}
		seen[holder] = struct{}{}
	}
	return nil
}

func recordChecksum(shard Shard, commitment []byte) [sha256.Size]byte {
	var generationBytes [8]byte
	binary.BigEndian.PutUint64(generationBytes[:], shard.KeyGeneration)
	var holderLength [8]byte
	binary.BigEndian.PutUint64(holderLength[:], uint64(len(shard.Holder)))
	var dataLength [8]byte
	binary.BigEndian.PutUint64(dataLength[:], uint64(len(shard.Data)))

	h := sha256.New()
	h.Write([]byte("vault-master-key-escrow-shard-v1\x00"))
	h.Write(generationBytes[:])
	h.Write([]byte{shard.ShardIndex})
	h.Write(holderLength[:])
	h.Write([]byte(shard.Holder))
	h.Write(dataLength[:])
	h.Write(shard.Data)
	h.Write(commitment)

	var out [sha256.Size]byte
	copy(out[:], h.Sum(nil))
	return out
}

func masterKeyCommitment(masterKey []byte) []byte {
	h := sha256.New()
	h.Write([]byte("vault-master-key-escrow-master-v1\x00"))
	h.Write(masterKey)
	return h.Sum(nil)
}

func validateRecordChecksum(record ShardRecord, shard Shard, commitment []byte) bool {
	expected := recordChecksum(shard, commitment)
	return subtle.ConstantTimeCompare(expected[:], record.Checksum) == 1
}

func equalChecksum(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}

func cloneRecord(record ShardRecord) ShardRecord {
	out := record
	out.Checksum = cloneBytes(record.Checksum)
	if record.ConsumedAt != nil {
		consumed := *record.ConsumedAt
		out.ConsumedAt = &consumed
	}
	return out
}

func cloneBytes(in []byte) []byte {
	if in == nil {
		return nil
	}
	out := make([]byte, len(in))
	copy(out, in)
	return out
}

func wipe(data []byte) {
	for i := range data {
		data[i] = 0
	}
}
