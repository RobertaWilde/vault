// Copyright IBM Corp. 2016, 2025
// SPDX-License-Identifier: BUSL-1.1

package escrow

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/hashicorp/go-hclog"
	"github.com/hashicorp/vault/sdk/physical"
	"github.com/hashicorp/vault/sdk/physical/inmem"
)

func newTestEscrow(t *testing.T) (*Escrow, physical.Backend) {
	t.Helper()

	backend, err := inmem.NewInmem(nil, hclog.NewNullLogger())
	if err != nil {
		t.Fatalf("failed to create inmem backend: %v", err)
	}
	return New(backend), backend
}

func testMasterKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func testHolders(count int) []string {
	holders := make([]string, count)
	for i := range holders {
		holders[i] = fmt.Sprintf("holder-%02d", i+1)
	}
	return holders
}

func mustInitialize(t *testing.T, e *Escrow, master []byte, holders []string, threshold int) []Shard {
	t.Helper()

	shards, err := e.Initialize(context.Background(), master, holders, threshold)
	if err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}
	return shards
}

func TestInitializeTableAndUnseal(t *testing.T) {
	ctx := context.Background()
	e, _ := newTestEscrow(t)
	master := testMasterKey()
	holders := testHolders(5)
	shards := mustInitialize(t, e, master, holders, 3)

	if len(shards) != 5 {
		t.Fatalf("expected 5 shards, got %d", len(shards))
	}
	for i, shard := range shards {
		if shard.KeyGeneration != 1 {
			t.Errorf("shard %d has generation %d", i, shard.KeyGeneration)
		}
		if shard.ShardIndex != uint8(i+1) {
			t.Errorf("shard %d has index %d", i, shard.ShardIndex)
		}
		if shard.Holder != holders[i] {
			t.Errorf("shard %d holder = %q, want %q", i, shard.Holder, holders[i])
		}
		if len(shard.Data) == 0 {
			t.Errorf("shard %d has no data", i)
		}
	}

	table, err := e.Table(ctx)
	if err != nil {
		t.Fatalf("Table failed: %v", err)
	}
	if table.KeyGeneration != 1 || table.Threshold != 3 || table.TotalShares != 5 {
		t.Fatalf("unexpected table metadata: %+v", table)
	}
	if len(table.Rows) != 5 {
		t.Fatalf("expected 5 rows, got %d", len(table.Rows))
	}
	for i, row := range table.Rows {
		if row.KeyGeneration != 1 {
			t.Errorf("row %d has generation %d", i, row.KeyGeneration)
		}
		if row.ShardIndex != uint8(i+1) {
			t.Errorf("row %d has shard index %d", i, row.ShardIndex)
		}
		if row.Holder != holders[i] {
			t.Errorf("row %d holder = %q, want %q", i, row.Holder, holders[i])
		}
		if len(row.Checksum) != 32 {
			t.Errorf("row %d has checksum length %d", i, len(row.Checksum))
		}
	}

	attempt, err := e.BeginUnseal(ctx)
	if err != nil {
		t.Fatalf("BeginUnseal failed: %v", err)
	}
	result, err := e.SubmitShard(ctx, attempt.ID, shards[0])
	if err != nil {
		t.Fatalf("SubmitShard 1 failed: %v", err)
	}
	if result.Complete || result.Received != 1 {
		t.Fatalf("unexpected first result: %+v", result)
	}

	if _, err := e.SubmitShard(ctx, attempt.ID, shards[0]); !errors.Is(err, ErrDuplicateShard) {
		t.Fatalf("expected duplicate shard error, got %v", err)
	}

	result, err = e.SubmitShard(ctx, attempt.ID, shards[1])
	if err != nil {
		t.Fatalf("SubmitShard 2 failed: %v", err)
	}
	if result.Complete || result.Received != 2 {
		t.Fatalf("unexpected second result: %+v", result)
	}

	result, err = e.SubmitShard(ctx, attempt.ID, shards[2])
	if err != nil {
		t.Fatalf("SubmitShard 3 failed: %v", err)
	}
	if !result.Complete {
		t.Fatalf("expected completed result: %+v", result)
	}
	if !bytes.Equal(result.MasterKey, master) {
		t.Fatalf("reconstructed master key does not match")
	}

	if _, err := e.SubmitShard(ctx, attempt.ID, shards[2]); !errors.Is(err, ErrReplayedShard) {
		t.Fatalf("expected completed attempt replay error, got %v", err)
	}

	nextAttempt, err := e.BeginUnseal(ctx)
	if err != nil {
		t.Fatalf("second BeginUnseal failed: %v", err)
	}
	if _, err := e.SubmitShard(ctx, nextAttempt.ID, shards[0]); !errors.Is(err, ErrReplayedShard) {
		t.Fatalf("expected consumed shard replay error, got %v", err)
	}

	table, err = e.Table(ctx)
	if err != nil {
		t.Fatalf("Table after unseal failed: %v", err)
	}
	for i := 0; i < 3; i++ {
		if table.Rows[i].ConsumedAt == nil {
			t.Errorf("row %d was not marked consumed", i)
		}
	}
	for i := 3; i < 5; i++ {
		if table.Rows[i].ConsumedAt != nil {
			t.Errorf("row %d should not be marked consumed", i)
		}
	}
}

func TestInsufficientShards(t *testing.T) {
	ctx := context.Background()
	e, _ := newTestEscrow(t)
	master := testMasterKey()
	shards := mustInitialize(t, e, master, testHolders(5), 3)

	if _, err := e.Unseal(ctx, shards[:2]); !errors.Is(err, ErrInsufficientShards) {
		t.Fatalf("expected insufficient shards error, got %v", err)
	}

	table, err := e.Table(ctx)
	if err != nil {
		t.Fatalf("Table failed: %v", err)
	}
	for i := 0; i < 2; i++ {
		if table.Rows[i].ConsumedAt != nil {
			t.Errorf("row %d should not be consumed after an incomplete attempt", i)
		}
	}
}

func TestUnsealWithMoreThanThresholdShards(t *testing.T) {
	ctx := context.Background()
	e, _ := newTestEscrow(t)
	master := testMasterKey()
	shards := mustInitialize(t, e, master, testHolders(5), 3)

	recovered, err := e.Unseal(ctx, shards)
	if err != nil {
		t.Fatalf("Unseal with all shards failed: %v", err)
	}
	if !bytes.Equal(recovered, master) {
		t.Fatalf("Unseal with all shards reconstructed incorrect master key")
	}

	table, err := e.Table(ctx)
	if err != nil {
		t.Fatalf("Table failed: %v", err)
	}
	for i := 0; i < 3; i++ {
		if table.Rows[i].ConsumedAt == nil {
			t.Errorf("row %d should be consumed", i)
		}
	}
	for i := 3; i < 5; i++ {
		if table.Rows[i].ConsumedAt != nil {
			t.Errorf("row %d should not be consumed because the threshold was already met", i)
		}
	}
}

func TestPreviousGenerationRejected(t *testing.T) {
	ctx := context.Background()
	e, _ := newTestEscrow(t)
	master := testMasterKey()
	oldShards := mustInitialize(t, e, master, testHolders(5), 3)

	newShards, err := e.Rotate(ctx, master, testHolders(4), 2)
	if err != nil {
		t.Fatalf("Rotate failed: %v", err)
	}
	if len(newShards) != 4 || newShards[0].KeyGeneration != 2 {
		t.Fatalf("unexpected rotated shards: %+v", newShards)
	}

	attempt, err := e.BeginUnseal(ctx)
	if err != nil {
		t.Fatalf("BeginUnseal failed: %v", err)
	}
	if _, err := e.SubmitShard(ctx, attempt.ID, oldShards[0]); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected stale generation error, got %v", err)
	}

	recovered, err := e.Unseal(ctx, newShards[:2])
	if err != nil {
		t.Fatalf("Unseal with new generation failed: %v", err)
	}
	if !bytes.Equal(recovered, master) {
		t.Fatalf("rotated shards reconstructed incorrect master key")
	}
}

func TestUnsealDuringThresholdAdjustment(t *testing.T) {
	ctx := context.Background()
	e, _ := newTestEscrow(t)
	master := testMasterKey()
	oldShards := mustInitialize(t, e, master, testHolders(5), 3)

	attempt, err := e.BeginUnseal(ctx)
	if err != nil {
		t.Fatalf("BeginUnseal failed: %v", err)
	}
	if _, err := e.SubmitShard(ctx, attempt.ID, oldShards[0]); err != nil {
		t.Fatalf("first old-generation shard failed: %v", err)
	}

	newShards, err := e.BeginRotation(ctx, master, testHolders(6), 4)
	if err != nil {
		t.Fatalf("BeginRotation failed: %v", err)
	}
	if len(newShards) != 6 || newShards[0].KeyGeneration != 2 {
		t.Fatalf("unexpected pending shards: %+v", newShards)
	}

	pendingTable, err := e.PendingTable(ctx)
	if err != nil {
		t.Fatalf("PendingTable failed: %v", err)
	}
	if pendingTable == nil || pendingTable.Threshold != 4 || pendingTable.KeyGeneration != 2 {
		t.Fatalf("unexpected pending table: %+v", pendingTable)
	}
	status, err := e.Status(ctx)
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if !status.RotationInProgress || status.KeyGeneration != 1 || status.PendingGeneration != 2 {
		t.Fatalf("unexpected status: %+v", status)
	}

	if _, err := e.SubmitShard(ctx, attempt.ID, oldShards[1]); err != nil {
		t.Fatalf("second old-generation shard failed during rotation: %v", err)
	}
	result, err := e.SubmitShard(ctx, attempt.ID, oldShards[2])
	if err != nil {
		t.Fatalf("third old-generation shard failed during rotation: %v", err)
	}
	if !result.Complete || !bytes.Equal(result.MasterKey, master) {
		t.Fatalf("old generation did not unseal during threshold adjustment: %+v", result)
	}

	if err := e.CommitRotation(ctx); err != nil {
		t.Fatalf("CommitRotation failed: %v", err)
	}
	if _, err := e.BeginUnseal(ctx); err != nil {
		t.Fatalf("BeginUnseal after commit failed: %v", err)
	}

	recovered, err := e.Unseal(ctx, newShards[:4])
	if err != nil {
		t.Fatalf("Unseal with adjusted threshold failed: %v", err)
	}
	if !bytes.Equal(recovered, master) {
		t.Fatalf("adjusted shards reconstructed incorrect master key")
	}
}

func TestCommittedRotationInvalidatesInFlightAttempt(t *testing.T) {
	ctx := context.Background()
	e, _ := newTestEscrow(t)
	master := testMasterKey()
	oldShards := mustInitialize(t, e, master, testHolders(4), 2)

	attempt, err := e.BeginUnseal(ctx)
	if err != nil {
		t.Fatalf("BeginUnseal failed: %v", err)
	}
	if _, err := e.BeginRotation(ctx, master, testHolders(4), 3); err != nil {
		t.Fatalf("BeginRotation failed: %v", err)
	}
	if err := e.CommitRotation(ctx); err != nil {
		t.Fatalf("CommitRotation failed: %v", err)
	}

	if _, err := e.SubmitShard(ctx, attempt.ID, oldShards[0]); !errors.Is(err, ErrStaleGeneration) {
		t.Fatalf("expected stale generation error after commit, got %v", err)
	}
}

func TestRotationRejectsDifferentMasterKey(t *testing.T) {
	ctx := context.Background()
	e, _ := newTestEscrow(t)
	master := testMasterKey()
	mustInitialize(t, e, master, testHolders(5), 3)

	other := make([]byte, len(master))
	copy(other, master)
	other[0] ^= 0xff
	if _, err := e.BeginRotation(ctx, other, testHolders(4), 2); !errors.Is(err, ErrMasterKeyMismatch) {
		t.Fatalf("expected master key mismatch, got %v", err)
	}
}

func TestStatePersistsThroughPhysicalBackend(t *testing.T) {
	ctx := context.Background()
	first, backend := newTestEscrow(t)
	master := testMasterKey()
	shards := mustInitialize(t, first, master, testHolders(5), 3)

	second := New(backend)
	if err := second.Refresh(ctx); err != nil {
		t.Fatalf("Refresh failed: %v", err)
	}
	table, err := second.Table(ctx)
	if err != nil {
		t.Fatalf("Table after reload failed: %v", err)
	}
	if table.KeyGeneration != 1 || table.Threshold != 3 || len(table.Rows) != 5 {
		t.Fatalf("unexpected reloaded table: %+v", table)
	}
	if err := second.ValidateShard(shards[0]); err != nil {
		t.Fatalf("ValidateShard after reload failed: %v", err)
	}

	recovered, err := second.Unseal(ctx, shards[:3])
	if err != nil {
		t.Fatalf("Unseal after reload failed: %v", err)
	}
	if !bytes.Equal(recovered, master) {
		t.Fatalf("reloaded escrow reconstructed incorrect master key")
	}
}

func TestConsumedShardPersistsAcrossReload(t *testing.T) {
	ctx := context.Background()
	first, backend := newTestEscrow(t)
	shards := mustInitialize(t, first, testMasterKey(), testHolders(4), 2)

	if _, err := first.Unseal(ctx, shards[:2]); err != nil {
		t.Fatalf("Unseal failed: %v", err)
	}

	second, err := NewWithContext(ctx, backend)
	if err != nil {
		t.Fatalf("NewWithContext failed: %v", err)
	}
	if err := second.ValidateShard(shards[0]); !errors.Is(err, ErrReplayedShard) {
		t.Fatalf("expected replayed shard after reload, got %v", err)
	}
}

func TestTamperedShardRejected(t *testing.T) {
	e, _ := newTestEscrow(t)
	master := testMasterKey()
	shards := mustInitialize(t, e, master, testHolders(4), 2)

	bad := shards[0]
	bad.Data = cloneBytes(bad.Data)
	bad.Data[0] ^= 0xff
	if err := e.ValidateShard(bad); !errors.Is(err, ErrInvalidShard) {
		t.Fatalf("expected tampered data to be rejected, got %v", err)
	}

	bad = shards[0]
	bad.Holder = "not-a-holder"
	if err := e.ValidateShard(bad); !errors.Is(err, ErrInvalidShard) {
		t.Fatalf("expected wrong holder to be rejected, got %v", err)
	}
}

func TestValidateShard10000Under200ms(t *testing.T) {
	e, _ := newTestEscrow(t)
	shards := mustInitialize(t, e, testMasterKey(), testHolders(5), 3)

	start := time.Now()
	for i := 0; i < 10000; i++ {
		if err := e.ValidateShard(shards[0]); err != nil {
			t.Fatalf("validation %d failed: %v", i, err)
		}
	}
	elapsed := time.Since(start)
	if elapsed > 200*time.Millisecond {
		t.Fatalf("10000 shard validations took %s, limit is 200ms", elapsed)
	}
	t.Logf("10000 shard validations took %s", elapsed)
}

func BenchmarkValidateShard(b *testing.B) {
	backend, err := inmem.NewInmem(nil, hclog.NewNullLogger())
	if err != nil {
		b.Fatalf("failed to create inmem backend: %v", err)
	}
	e := New(backend)
	shards, err := e.Initialize(context.Background(), testMasterKey(), testHolders(5), 3)
	if err != nil {
		b.Fatalf("Initialize failed: %v", err)
	}
	shard := shards[0]

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := e.ValidateShard(shard); err != nil {
			b.Fatalf("validation failed: %v", err)
		}
	}
}
