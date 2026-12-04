package poolrotation

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultPollInterval          = 30 * time.Second
	defaultPollTimeout           = 10 * time.Second
	defaultOpenTimeout           = 10 * time.Second
	defaultPingTimeout           = 5 * time.Second
	defaultDrainTimeout          = 5 * time.Second
	defaultDrainPollInterval     = 25 * time.Millisecond
	defaultCloseAttempts         = 5
	defaultCloseRetryInterval    = 10 * time.Millisecond
	defaultCloseRetryMaxInterval = time.Second
	defaultReclaimRetryInterval  = 5 * time.Second
	defaultShutdownTimeout       = 10 * time.Second
)

var (
	// ErrCoordinatorClosed is returned after Shutdown has started.
	ErrCoordinatorClosed = errors.New("poolrotation: coordinator is closed")
	// ErrNoActivePool is returned by convenience query methods before initialization.
	ErrNoActivePool = errors.New("poolrotation: no active database pool")
)

// Reason describes why a credential generation was applied.
type Reason string

const (
	ReasonInitial   Reason = "initial"
	ReasonPoll      Reason = "poll"
	ReasonEvent     Reason = "vault-event"
	ReasonManual    Reason = "manual"
	ReasonAuthError Reason = "authentication-error"
	ReasonBootstrap Reason = "bootstrap"
)

// Credential is the database account material needed to open a pool.
type Credential struct {
	// Generation is an optional monotonic rotation marker. When empty, the
	// username, password and lease ID are used to detect a new generation.
	Generation string
	Username   string
	Password   string
	LeaseID    string
	ExpiresAt  time.Time
}

func (c Credential) validate() error {
	if c.Username == "" {
		return errors.New("poolrotation: credential username is empty")
	}
	if c.Password == "" {
		return errors.New("poolrotation: credential password is empty")
	}
	return nil
}

// Fingerprint identifies a credential generation. Distinct fingerprints cause
// a new pool generation to be opened.
func (c Credential) Fingerprint() string {
	if c.Generation != "" {
		return "generation:" + c.Generation
	}
	return "credential:" + c.Username + "\x00" + c.Password + "\x00" + c.LeaseID
}

func (c Credential) label() string {
	if c.Generation != "" {
		return c.Username + "@" + c.Generation
	}
	return c.Username
}

// Pool is the subset of *database/sql.DB used by the coordinator. Any pool
// wrapper that implements these methods can participate.
type Pool interface {
	PingContext(ctx context.Context) error
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	Close() error
	Stats() sql.DBStats
}

// ForceCloser is an optional fallback implemented by pools whose ordinary
// Close call cannot release a stuck driver connection.
type ForceCloser interface {
	ForceClose() error
}

// CredentialProvider returns the current Vault database credential.
type CredentialProvider interface {
	FetchCredential(ctx context.Context) (Credential, error)
}

// CredentialProviderFunc adapts a function to CredentialProvider.
type CredentialProviderFunc func(ctx context.Context) (Credential, error)

// FetchCredential implements CredentialProvider.
func (f CredentialProviderFunc) FetchCredential(ctx context.Context) (Credential, error) {
	return f(ctx)
}

// PoolFactory opens and configures a pool for one credential generation.
type PoolFactory func(ctx context.Context, credential Credential) (Pool, error)

// AlertLevel is the severity of a rotation/reclamation alert.
type AlertLevel int

const (
	AlertWarning AlertLevel = iota
	AlertCritical
)

// Alert kinds are stable identifiers for alert routing and metrics.
const (
	AlertCredentialFetchFailed  = "database_pool_credential_fetch_failed"
	AlertNewPoolOpenFailed      = "database_pool_open_failed"
	AlertNewPoolVerifyFailed    = "database_pool_verify_failed"
	AlertPoolReclaimFailed      = "database_pool_reclaim_failed"
	AlertPoolReclaimRecovered   = "database_pool_reclaim_recovered"
	AlertAuthenticationDetected = "database_pool_authentication_failure"
)

// Alert is a single operational event that must be delivered to an alerting
// system. Recipients should treat AlertCritical as page-worthy.
type Alert struct {
	Time       time.Time
	Level      AlertLevel
	Kind       string
	Reason     string
	Message    string
	Generation uint64
	Credential Credential
	Attempt    int
	Err        error
	Details    map[string]string
}

// Alerter receives rotation and reclamation alerts.
type Alerter interface {
	Alert(ctx context.Context, alert Alert)
}

// AlerterFunc adapts a function to Alerter.
type AlerterFunc func(ctx context.Context, alert Alert)

// Alert implements Alerter.
func (f AlerterFunc) Alert(ctx context.Context, alert Alert) {
	f(ctx, alert)
}

// SlogAlerter delivers alerts through a structured logger. Production
// deployments should supply an Alerter that forwards to their monitoring or
// incident system.
type SlogAlerter struct {
	Logger *slog.Logger
}

// NewSlogAlerter creates a logging alerter.
func NewSlogAlerter(logger *slog.Logger) *SlogAlerter {
	if logger == nil {
		logger = slog.Default()
	}
	return &SlogAlerter{Logger: logger}
}

// Alert implements Alerter.
func (a *SlogAlerter) Alert(ctx context.Context, alert Alert) {
	args := []any{
		"kind", alert.Kind,
		"generation", alert.Generation,
		"credential", alert.Credential.label(),
		"attempt", alert.Attempt,
		"message", alert.Message,
	}
	if alert.Err != nil {
		args = append(args, "error", alert.Err.Error())
	}
	for key, value := range alert.Details {
		args = append(args, key, value)
	}
	if alert.Level == AlertCritical {
		a.Logger.ErrorContext(ctx, "database credential pool alert", args...)
		return
	}
	a.Logger.WarnContext(ctx, "database credential pool alert", args...)
}

// Config configures a Coordinator.
type Config struct {
	// Provider supplies the latest credential, typically from Vault's
	// database secrets engine API.
	Provider CredentialProvider
	// Factory creates a pool for a credential generation.
	Factory PoolFactory
	// Alerter receives failures. When nil, alerts are written to slog.
	Alerter Alerter
	// Logger is used for non-alert diagnostic logging.
	Logger *slog.Logger
	// Listeners are invoked after a new generation becomes active.
	Listeners []RotationListener

	// PollInterval controls the fallback credential refresh loop. It is also
	// the polling interval for Vault static-creds rotation detection.
	PollInterval time.Duration
	// PollTimeout bounds each provider refresh call.
	PollTimeout time.Duration
	// OpenTimeout bounds pool creation.
	OpenTimeout time.Duration
	// PingTimeout bounds the post-open connectivity check.
	PingTimeout time.Duration

	// DrainTimeout is the maximum time to wait for retired pool connections
	// to become idle before Close is called.
	DrainTimeout time.Duration
	// DrainPollInterval controls idle-connection polling.
	DrainPollInterval time.Duration

	// CloseAttempts is the number of close attempts in one fast retry burst.
	CloseAttempts int
	// CloseRetryInterval is the initial backoff between close attempts.
	CloseRetryInterval time.Duration
	// CloseRetryMaxInterval caps exponential close backoff.
	CloseRetryMaxInterval time.Duration
	// ReclaimRetryInterval is the long retry interval after a close burst
	// and optional ForceClose fallback do not succeed.
	ReclaimRetryInterval time.Duration
	// ShutdownTimeout bounds Coordinator.Shutdown's wait for background work.
	ShutdownTimeout time.Duration

	// SkipNewPoolPing disables the coordinator's post-open Ping. Set this
	// when PoolFactory already verifies connectivity.
	SkipNewPoolPing bool
	// AuthErrorClassifier identifies database access-denied errors that
	// should trigger an immediate credential refresh and one retry.
	AuthErrorClassifier func(error) bool
}

func (c *Config) withDefaults() error {
	if c.Provider == nil {
		return errors.New("poolrotation: Config.Provider is required")
	}
	if c.Factory == nil {
		return errors.New("poolrotation: Config.Factory is required")
	}
	if c.Alerter == nil {
		c.Alerter = NewSlogAlerter(c.Logger)
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.PollInterval <= 0 {
		c.PollInterval = defaultPollInterval
	}
	if c.PollTimeout <= 0 {
		c.PollTimeout = defaultPollTimeout
	}
	if c.OpenTimeout <= 0 {
		c.OpenTimeout = defaultOpenTimeout
	}
	if c.PingTimeout <= 0 {
		c.PingTimeout = defaultPingTimeout
	}
	if c.DrainTimeout < 0 {
		c.DrainTimeout = defaultDrainTimeout
	}
	if c.DrainPollInterval <= 0 {
		c.DrainPollInterval = defaultDrainPollInterval
	}
	if c.CloseAttempts <= 0 {
		c.CloseAttempts = defaultCloseAttempts
	}
	if c.CloseRetryInterval <= 0 {
		c.CloseRetryInterval = defaultCloseRetryInterval
	}
	if c.CloseRetryMaxInterval <= 0 {
		c.CloseRetryMaxInterval = defaultCloseRetryMaxInterval
	}
	if c.ReclaimRetryInterval <= 0 {
		c.ReclaimRetryInterval = defaultReclaimRetryInterval
	}
	if c.ShutdownTimeout <= 0 {
		c.ShutdownTimeout = defaultShutdownTimeout
	}
	if c.AuthErrorClassifier == nil {
		c.AuthErrorClassifier = IsAuthenticationError
	}
	return nil
}

// Generation is an immutable view of one active or retired pool generation.
type Generation struct {
	ID         uint64
	Credential Credential
	Pool       Pool
	CreatedAt  time.Time
	done       <-chan struct{}
}

// Done is closed when the generation's pool has been reclaimed.
func (g *Generation) Done() <-chan struct{} {
	return g.done
}

// RotationReport describes a successful Apply/Notify/Rotate call.
type RotationReport struct {
	Unchanged bool
	Reason    Reason
	Previous  *Generation
	Current   *Generation
}

// RotationEvent is delivered to configured listeners after a swap.
type RotationEvent struct {
	Report RotationReport
	Reason Reason
	At     time.Time
}

// RotationListener observes completed pool generation swaps.
type RotationListener func(ctx context.Context, event RotationEvent)

type managedGeneration struct {
	id         uint64
	credential Credential
	pool       Pool
	createdAt  time.Time
	closeDone  chan struct{}

	closeMu  sync.Mutex
	closed   bool
	closeErr error
	attempts atomic.Int32
}

func (g *managedGeneration) close() error {
	g.closeMu.Lock()
	defer g.closeMu.Unlock()
	if g.closed {
		return g.closeErr
	}
	g.closeErr = g.pool.Close()
	if g.closeErr == nil {
		g.closed = true
		close(g.closeDone)
	}
	return g.closeErr
}

func (g *managedGeneration) markForceClosed() {
	g.closeMu.Lock()
	defer g.closeMu.Unlock()
	if g.closed {
		return
	}
	g.closed = true
	g.closeErr = nil
	close(g.closeDone)
}

// Coordinator keeps exactly one active pool generation and reclaims retired
// generations asynchronously.
type Coordinator struct {
	cfg Config

	bgCtx  context.Context
	cancel context.CancelFunc

	rotateMu    sync.Mutex
	startMu     sync.Mutex
	started     bool
	closed      atomic.Bool
	mu          sync.RWMutex
	current     *managedGeneration
	generations map[uint64]*managedGeneration
	wg          sync.WaitGroup
	nextID      atomic.Uint64
}

// New creates a Coordinator. No Vault or database calls are made until
// Initialize or Start.
func New(cfg Config) (*Coordinator, error) {
	if err := cfg.withDefaults(); err != nil {
		return nil, err
	}
	backgroundCtx, cancel := context.WithCancel(context.Background())
	return &Coordinator{
		cfg:         cfg,
		bgCtx:       backgroundCtx,
		cancel:      cancel,
		generations: make(map[uint64]*managedGeneration),
	}, nil
}

// Initialize fetches the first credential and opens the initial pool.
func (c *Coordinator) Initialize(ctx context.Context) error {
	credential, err := c.cfg.Provider.FetchCredential(ctx)
	if err != nil {
		c.alert(ctx, Alert{
			Level:   AlertWarning,
			Kind:    AlertCredentialFetchFailed,
			Reason:  string(ReasonInitial),
			Err:     err,
			Message: "failed to fetch initial Vault database credential",
		})
		return fmt.Errorf("fetch initial database credential: %w", err)
	}
	_, err = c.Apply(ctx, credential, ReasonInitial)
	return err
}

// Start starts the fallback polling loop and initializes the coordinator when
// Initialize has not already been called.
func (c *Coordinator) Start(ctx context.Context) error {
	if c.closed.Load() {
		return ErrCoordinatorClosed
	}
	c.startMu.Lock()
	if c.started {
		c.startMu.Unlock()
		return nil
	}
	c.started = true
	c.startMu.Unlock()

	if c.Current() == nil {
		if err := c.Initialize(ctx); err != nil {
			c.startMu.Lock()
			c.started = false
			c.startMu.Unlock()
			return err
		}
	}
	c.wg.Add(1)
	go c.pollLoop(c.bgCtx)
	return nil
}

// Run starts the coordinator and blocks until ctx is canceled, then shuts
// down all pools.
func (c *Coordinator) Run(ctx context.Context) error {
	if err := c.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), c.cfg.ShutdownTimeout)
	defer cancel()
	return c.Shutdown(shutdownCtx)
}

// Rotate fetches the latest credential from the provider and applies it. It
// is the polling-oriented entry point.
func (c *Coordinator) Rotate(ctx context.Context) (*RotationReport, error) {
	credential, err := c.cfg.Provider.FetchCredential(ctx)
	if err != nil {
		c.alert(ctx, Alert{
			Level:   AlertWarning,
			Kind:    AlertCredentialFetchFailed,
			Attempt: 0,
			Err:     err,
			Message: "failed to fetch rotated Vault database credential",
		})
		return nil, fmt.Errorf("fetch rotated database credential: %w", err)
	}
	return c.Apply(ctx, credential, ReasonPoll)
}

// Notify is the invalidation entry point for Vault events, file watchers,
// SIGHUP handlers or another rotation signal. It refetches the current
// credential before swapping pools.
func (c *Coordinator) Notify(ctx context.Context) (*RotationReport, error) {
	credential, err := c.cfg.Provider.FetchCredential(ctx)
	if err != nil {
		c.alert(ctx, Alert{
			Level:   AlertWarning,
			Kind:    AlertCredentialFetchFailed,
			Err:     err,
			Message: "failed to fetch credential after rotation notification",
		})
		return nil, fmt.Errorf("fetch notified database credential: %w", err)
	}
	return c.Apply(ctx, credential, ReasonEvent)
}

// Apply swaps in an already-known credential generation. A repeated
// fingerprint is a no-op.
func (c *Coordinator) Apply(ctx context.Context, credential Credential, reason Reason) (*RotationReport, error) {
	return c.apply(ctx, credential, reason, false)
}

func (c *Coordinator) apply(ctx context.Context, credential Credential, reason Reason, force bool) (*RotationReport, error) {
	if c.closed.Load() {
		return nil, ErrCoordinatorClosed
	}
	if err := credential.validate(); err != nil {
		return nil, err
	}

	c.rotateMu.Lock()
	defer c.rotateMu.Unlock()
	if c.closed.Load() {
		return nil, ErrCoordinatorClosed
	}

	c.mu.RLock()
	current := c.current
	c.mu.RUnlock()

	if !force && current != nil && current.credential.Fingerprint() == credential.Fingerprint() {
		view := c.view(current)
		return &RotationReport{Unchanged: true, Reason: reason, Previous: view, Current: view}, nil
	}

	openCtx, cancelOpen := context.WithTimeout(ctx, c.cfg.OpenTimeout)
	pool, err := c.cfg.Factory(openCtx, credential)
	cancelOpen()
	if err != nil {
		c.alert(ctx, Alert{
			Level:      AlertCritical,
			Kind:       AlertNewPoolOpenFailed,
			Credential: credential,
			Err:        err,
			Message:    "failed to open pool for rotated credential",
		})
		return nil, fmt.Errorf("open pool for credential %s: %w", credential.label(), err)
	}

	if !c.cfg.SkipNewPoolPing {
		pingCtx, cancelPing := context.WithTimeout(ctx, c.cfg.PingTimeout)
		err = pool.PingContext(pingCtx)
		cancelPing()
		if err != nil {
			_ = pool.Close()
			c.alert(ctx, Alert{
				Level:      AlertCritical,
				Kind:       AlertNewPoolVerifyFailed,
				Credential: credential,
				Err:        err,
				Message:    "new pool failed connectivity verification",
			})
			return nil, fmt.Errorf("verify pool for credential %s: %w", credential.label(), err)
		}
	}

	generation := &managedGeneration{
		id:         c.nextID.Add(1),
		credential: credential,
		pool:       pool,
		createdAt:  time.Now().UTC(),
		closeDone:  make(chan struct{}),
	}

	c.mu.Lock()
	previous := c.current
	c.current = generation
	c.generations[generation.id] = generation
	c.mu.Unlock()

	report := &RotationReport{
		Reason:   reason,
		Previous: c.view(previous),
		Current:  c.view(generation),
	}

	event := RotationEvent{Report: *report, Reason: reason, At: time.Now().UTC()}
	c.wg.Add(1)
	go c.fireListeners(c.bgCtx, event)

	if previous != nil {
		c.wg.Add(1)
		go c.reclaimGeneration(c.bgCtx, previous, reason)
	}

	return report, nil
}

func (c *Coordinator) view(generation *managedGeneration) *Generation {
	if generation == nil {
		return nil
	}
	return &Generation{
		ID:         generation.id,
		Credential: generation.credential,
		Pool:       generation.pool,
		CreatedAt:  generation.createdAt,
		done:       generation.closeDone,
	}
}

// Current returns the active generation, or nil before initialization.
func (c *Coordinator) Current() *Generation {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.view(c.current)
}

// WaitGenerationClosed waits until a retired generation's pool has been
// successfully reclaimed.
func (c *Coordinator) WaitGenerationClosed(ctx context.Context, generationID uint64, timeout time.Duration) error {
	c.mu.RLock()
	generation := c.generations[generationID]
	c.mu.RUnlock()
	if generation == nil {
		return fmt.Errorf("poolrotation: generation %d not found", generationID)
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	select {
	case <-generation.closeDone:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("wait for generation %d reclamation: %w", generationID, ctx.Err())
	}
}

// PingContext pings the active pool.
func (c *Coordinator) PingContext(ctx context.Context) error {
	current := c.Current()
	if current == nil {
		return ErrNoActivePool
	}
	return current.Pool.PingContext(ctx)
}

// QueryContext runs a query on the active pool. An authentication-class error
// triggers one forced credential refresh and a single retry on the new pool.
func (c *Coordinator) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	current := c.Current()
	if current == nil {
		return nil, ErrNoActivePool
	}
	rows, err := current.Pool.QueryContext(ctx, query, args...)
	if err == nil || !c.cfg.AuthErrorClassifier(err) {
		return rows, err
	}

	c.alert(ctx, Alert{
		Level:      AlertCritical,
		Kind:       AlertAuthenticationDetected,
		Generation: current.ID,
		Credential: current.Credential,
		Err:        err,
		Message:    "active pool rejected credentials; forcing rotation",
	})
	refreshed, refreshErr := c.refreshAfterAuthError(ctx)
	if refreshErr != nil {
		c.cfg.Logger.WarnContext(ctx, "authentication-error refresh failed", "error", refreshErr)
		return rows, err
	}
	return refreshed.Pool.QueryContext(ctx, query, args...)
}

// ExecContext runs an exec on the active pool with the same authentication
// recovery behavior as QueryContext.
func (c *Coordinator) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	current := c.Current()
	if current == nil {
		return nil, ErrNoActivePool
	}
	result, err := current.Pool.ExecContext(ctx, query, args...)
	if err == nil || !c.cfg.AuthErrorClassifier(err) {
		return result, err
	}

	c.alert(ctx, Alert{
		Level:      AlertCritical,
		Kind:       AlertAuthenticationDetected,
		Generation: current.ID,
		Credential: current.Credential,
		Err:        err,
		Message:    "active pool rejected credentials; forcing rotation",
	})
	refreshed, refreshErr := c.refreshAfterAuthError(ctx)
	if refreshErr != nil {
		c.cfg.Logger.WarnContext(ctx, "authentication-error refresh failed", "error", refreshErr)
		return result, err
	}
	return refreshed.Pool.ExecContext(ctx, query, args...)
}

func (c *Coordinator) refreshAfterAuthError(ctx context.Context) (*Generation, error) {
	credential, err := c.cfg.Provider.FetchCredential(ctx)
	if err != nil {
		return nil, err
	}
	report, err := c.apply(ctx, credential, ReasonAuthError, true)
	if err != nil {
		return nil, err
	}
	return report.Current, nil
}

// Shutdown stops background work and closes every pool generation.
func (c *Coordinator) Shutdown(ctx context.Context) error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	c.cancel()
	shutdownCtx, cancelShutdown := context.WithTimeout(ctx, c.cfg.ShutdownTimeout)
	defer cancelShutdown()

	c.rotateMu.Lock()
	c.rotateMu.Unlock()

	c.mu.Lock()
	generations := make([]*managedGeneration, 0, len(c.generations))
	for _, generation := range c.generations {
		generations = append(generations, generation)
	}
	c.current = nil
	c.mu.Unlock()

	var closeErrs []error
	for _, generation := range generations {
		err := closePoolWithTimeout(shutdownCtx, generation, c.cfg.ShutdownTimeout)
		if err != nil && !errors.Is(err, context.Canceled) {
			closeErrs = append(closeErrs, fmt.Errorf("generation %d: %w", generation.id, err))
			c.alert(ctx, Alert{
				Level:      AlertCritical,
				Kind:       AlertPoolReclaimFailed,
				Generation: generation.id,
				Credential: generation.credential,
				Err:        err,
				Message:    "coordinator shutdown failed to close pool generation",
			})
		}
	}

	waitDone := make(chan struct{})
	go func() {
		c.wg.Wait()
		close(waitDone)
	}()
	select {
	case <-waitDone:
	case <-shutdownCtx.Done():
		closeErrs = append(closeErrs, ctx.Err())
	}
	return errors.Join(closeErrs...)
}

func closePoolWithTimeout(ctx context.Context, generation *managedGeneration, timeout time.Duration) error {
	done := make(chan error, 1)
	go func() {
		done <- generation.close()
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return fmt.Errorf("pool close timed out after %s", timeout)
	}
}

func (c *Coordinator) pollLoop(ctx context.Context) {
	defer c.wg.Done()
	ticker := time.NewTicker(c.cfg.PollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			pollCtx, cancel := context.WithTimeout(ctx, c.cfg.PollTimeout)
			if _, err := c.Notify(pollCtx); err != nil {
				c.cfg.Logger.WarnContext(pollCtx, "periodic credential refresh failed", "error", err)
			}
			cancel()
		}
	}
}

func (c *Coordinator) fireListeners(ctx context.Context, event RotationEvent) {
	defer c.wg.Done()
	for _, listener := range c.cfg.Listeners {
		if listener == nil {
			continue
		}
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					c.cfg.Logger.ErrorContext(ctx, "rotation listener panicked", "panic", recovered)
				}
			}()
			listener(ctx, event)
		}()
	}
}

func (c *Coordinator) reclaimGeneration(ctx context.Context, generation *managedGeneration, reason Reason) {
	defer c.wg.Done()
	c.drainPool(ctx, generation)

	attempt := 0
	for {
		attempt++
		err := generation.close()
		if err == nil {
			if attempt > 1 {
				c.alert(ctx, Alert{
					Level:      AlertWarning,
					Kind:       AlertPoolReclaimRecovered,
					Generation: generation.id,
					Credential: generation.credential,
					Attempt:    attempt,
					Reason:     string(reason),
					Message:    "retired pool reclaimed after close retry",
				})
			}
			c.cfg.Logger.DebugContext(ctx, "retired database pool reclaimed",
				"generation", generation.id, "credential", generation.credential.label(), "reason", reason)
			return
		}

		generation.attempts.Store(int32(attempt))
		c.alert(ctx, Alert{
			Level:      AlertWarning,
			Kind:       AlertPoolReclaimFailed,
			Generation: generation.id,
			Credential: generation.credential,
			Attempt:    attempt,
			Err:        err,
			Details:    map[string]string{"reason": string(reason)},
			Message:    "graceful close of retired database pool failed",
		})

		if attempt < c.cfg.CloseAttempts {
			wait := retryBackoff(attempt, c.cfg.CloseRetryInterval, c.cfg.CloseRetryMaxInterval)
			if !sleepContext(ctx, wait) {
				return
			}
			continue
		}

		c.alert(ctx, Alert{
			Level:      AlertCritical,
			Kind:       AlertPoolReclaimFailed,
			Generation: generation.id,
			Credential: generation.credential,
			Attempt:    attempt,
			Err:        err,
			Details:    map[string]string{"reason": string(reason), "fallback": "force-close-and-long-retry"},
			Message:    "retired pool close failed repeatedly; invoking reclamation fallback",
		})

		if forceCloser, ok := generation.pool.(ForceCloser); ok {
			if forceErr := forceCloser.ForceClose(); forceErr == nil {
				generation.markForceClosed()
				c.alert(ctx, Alert{
					Level:      AlertWarning,
					Kind:       AlertPoolReclaimRecovered,
					Generation: generation.id,
					Credential: generation.credential,
					Attempt:    attempt,
					Details:    map[string]string{"fallback": "force-close"},
					Message:    "retired pool reclaimed by force-close fallback",
				})
				return
			} else {
				c.alert(ctx, Alert{
					Level:      AlertCritical,
					Kind:       AlertPoolReclaimFailed,
					Generation: generation.id,
					Credential: generation.credential,
					Attempt:    attempt + 1,
					Err:        forceErr,
					Details:    map[string]string{"fallback": "force-close"},
					Message:    "force-close fallback failed",
				})
			}
		}

		if !sleepContext(ctx, c.cfg.ReclaimRetryInterval) {
			return
		}
		attempt = 0
	}
}

func (c *Coordinator) drainPool(ctx context.Context, generation *managedGeneration) {
	if c.cfg.DrainTimeout <= 0 {
		return
	}
	deadline := time.Now().Add(c.cfg.DrainTimeout)
	ticker := time.NewTicker(c.cfg.DrainPollInterval)
	defer ticker.Stop()

	for {
		stats := generation.pool.Stats()
		if stats.InUse == 0 {
			return
		}
		remaining := time.Until(deadline)
		if remaining <= 0 {
			c.cfg.Logger.WarnContext(ctx, "drain deadline reached; closing retired pool",
				"generation", generation.id, "in_use", stats.InUse, "idle", stats.Idle)
			return
		}
		wait := minDuration(c.cfg.DrainPollInterval, remaining)
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

func (c *Coordinator) alert(ctx context.Context, alert Alert) {
	if alert.Time.IsZero() {
		alert.Time = time.Now().UTC()
	}
	if alert.Level == 0 {
		alert.Level = AlertWarning
	}
	c.cfg.Alerter.Alert(ctx, alert)
}

func sleepContext(ctx context.Context, duration time.Duration) bool {
	if duration <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(duration)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

func retryBackoff(attempt int, initial, maximum time.Duration) time.Duration {
	if attempt <= 1 {
		return initial
	}
	shift := attempt - 1
	if shift > 30 {
		shift = 30
	}
	backoff := initial << shift
	if backoff <= 0 || backoff > maximum {
		return maximum
	}
	return backoff
}

func minDuration(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
