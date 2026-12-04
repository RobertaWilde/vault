package poolrotation

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const acceptanceReclaimThreshold = 2 * time.Second

// TestAcceptance_ThreeRotationsInvalidateOldPools is the end-to-end gate for
// the requested behavior: three Vault-style credential rotations swap pool
// generations, every old physical connection is closed within the threshold,
// and business queries continue to succeed on the newest pool.
func TestAcceptance_ThreeRotationsInvalidateOldPools(t *testing.T) {
	state := newFakeSQLState()
	driverName := registerFakeSQLDriver(t, state)
	alerts := &recordingAlerter{}

	coordinator, err := New(Config{
		Provider: CredentialProviderFunc(func(context.Context) (Credential, error) {
			return state.current(), nil
		}),
		Factory:               fakeSQLPoolFactory(driverName),
		Alerter:               alerts,
		DrainTimeout:          100 * time.Millisecond,
		DrainPollInterval:     5 * time.Millisecond,
		CloseAttempts:         3,
		CloseRetryInterval:    2 * time.Millisecond,
		CloseRetryMaxInterval: 10 * time.Millisecond,
		ReclaimRetryInterval:  5 * time.Millisecond,
		ShutdownTimeout:       2 * time.Second,
		PingTimeout:           time.Second,
	})
	require.NoError(t, err)

	ctx := context.Background()
	require.NoError(t, coordinator.Initialize(ctx))

	initial := coordinator.Current()
	require.Equal(t, "rotation-1", initial.Credential.Generation)
	initialDB, ok := initial.Pool.(*sql.DB)
	require.True(t, ok)
	populateIdleConnections(t, initialDB, 4)
	assertQueryGeneration(t, initial.Pool, "rotation-1")

	for rotation := 1; rotation <= 3; rotation++ {
		assertQueryGeneration(t, coordinator.Current().Pool, state.current().Generation)

		rotationStartedAt := time.Now()
		nextCredential := state.rotate()

		report, err := coordinator.Notify(ctx)
		require.NoError(t, err)
		require.False(t, report.Unchanged)
		require.Equal(t, nextCredential.Generation, report.Current.Credential.Generation)
		require.NotNil(t, report.Previous)

		for range 5 {
			assertQueryGeneration(t, coordinator.Current().Pool, nextCredential.Generation)
		}

		require.NoError(t, coordinator.WaitGenerationClosed(ctx, report.Previous.ID, acceptanceReclaimThreshold))
		require.Eventually(t, func() bool {
			return state.allClosedForGeneration(report.Previous.Credential.Generation)
		}, acceptanceReclaimThreshold, 5*time.Millisecond)
		require.Empty(t, state.openConnectionsForGeneration(report.Previous.Credential.Generation))

		elapsed := time.Since(rotationStartedAt)
		require.Lessf(t, elapsed, acceptanceReclaimThreshold,
			"rotation %d old connections were not reclaimed within threshold: %s", rotation, elapsed)
	}

	require.Equal(t, "rotation-4", coordinator.Current().Credential.Generation)
	for version := 1; version <= 3; version++ {
		generation := fmt.Sprintf("rotation-%d", version)
		require.True(t, state.allClosedForGeneration(generation), "old generation %s still open", generation)
	}

	rows, err := coordinator.QueryContext(ctx, "SELECT generation")
	require.NoError(t, err)
	require.True(t, rows.Next())
	var activeGeneration string
	require.NoError(t, rows.Scan(&activeGeneration))
	require.Equal(t, "rotation-4", activeGeneration)
	require.NoError(t, rows.Close())

	require.Empty(t, alerts.snapshot(), "happy-path rotation must not emit alerts")
	require.NoError(t, coordinator.Shutdown(ctx))
	require.Eventually(t, state.allConnectionsClosed, time.Second, 5*time.Millisecond)
}

// TestAcceptance_ReclaimFailureAlertsAndRetries verifies that a failing Close
// is retried with backoff and every failure is alerted until recovery.
func TestAcceptance_ReclaimFailureAlertsAndRetries(t *testing.T) {
	alerts := &recordingAlerter{}
	oldPool := &stubPool{failCloseTimes: 2}
	newPool := &stubPool{}

	coordinator, err := New(Config{
		Provider: CredentialProviderFunc(func(context.Context) (Credential, error) {
			return Credential{Username: "app", Password: "current"}, nil
		}),
		Factory: func(_ context.Context, credential Credential) (Pool, error) {
			if credential.Generation == "old" {
				return oldPool, nil
			}
			return newPool, nil
		},
		Alerter:               alerts,
		DrainTimeout:          0,
		CloseAttempts:         3,
		CloseRetryInterval:    time.Millisecond,
		CloseRetryMaxInterval: 5 * time.Millisecond,
		ReclaimRetryInterval:  time.Hour,
		ShutdownTimeout:       time.Second,
	})
	require.NoError(t, err)

	ctx := context.Background()
	_, err = coordinator.Apply(ctx, Credential{Generation: "old", Username: "app", Password: "old"}, ReasonInitial)
	require.NoError(t, err)
	report, err := coordinator.Apply(ctx, Credential{Generation: "new", Username: "app", Password: "new"}, ReasonEvent)
	require.NoError(t, err)

	require.NoError(t, coordinator.WaitGenerationClosed(ctx, report.Previous.ID, 2*time.Second))
	require.Equal(t, int32(3), oldPool.closeCalls.Load())
	require.True(t, oldPool.isClosed())

	failureAlerts := 0
	recoveredAlerts := 0
	for _, alert := range alerts.snapshot() {
		switch alert.Kind {
		case AlertPoolReclaimFailed:
			failureAlerts++
			require.ErrorContains(t, alert.Err, "close failure")
		case AlertPoolReclaimRecovered:
			recoveredAlerts++
		}
	}
	require.GreaterOrEqual(t, failureAlerts, 2)
	require.GreaterOrEqual(t, recoveredAlerts, 1)
	require.NoError(t, coordinator.Shutdown(ctx))
}

// TestAcceptance_PersistentReclaimFailureUsesForceFallbackAndAlerts verifies
// the last-resort path: ordinary Close keeps failing, ForceClose succeeds, and
// a critical alert is emitted for the reclaim failure.
func TestAcceptance_PersistentReclaimFailureUsesForceFallbackAndAlerts(t *testing.T) {
	alerts := &recordingAlerter{}
	oldPool := &stubPool{alwaysFailClose: true}
	newPool := &stubPool{}

	coordinator, err := New(Config{
		Provider: CredentialProviderFunc(func(context.Context) (Credential, error) {
			return Credential{Username: "app", Password: "current"}, nil
		}),
		Factory: func(_ context.Context, credential Credential) (Pool, error) {
			if credential.Generation == "old" {
				return oldPool, nil
			}
			return newPool, nil
		},
		Alerter:               alerts,
		DrainTimeout:          0,
		CloseAttempts:         2,
		CloseRetryInterval:    time.Millisecond,
		CloseRetryMaxInterval: time.Millisecond,
		ReclaimRetryInterval:  time.Hour,
		ShutdownTimeout:       time.Second,
	})
	require.NoError(t, err)

	ctx := context.Background()
	_, err = coordinator.Apply(ctx, Credential{Generation: "old", Username: "app", Password: "old"}, ReasonInitial)
	require.NoError(t, err)
	report, err := coordinator.Apply(ctx, Credential{Generation: "new", Username: "app", Password: "new"}, ReasonEvent)
	require.NoError(t, err)

	require.NoError(t, coordinator.WaitGenerationClosed(ctx, report.Previous.ID, 2*time.Second))
	require.Equal(t, int32(2), oldPool.closeCalls.Load())
	require.Equal(t, int32(1), oldPool.forceCalls.Load())
	require.True(t, oldPool.isClosed())

	var criticalFailure *Alert
	for _, alert := range alerts.snapshot() {
		if alert.Kind == AlertPoolReclaimFailed && alert.Level == AlertCritical {
			alertCopy := alert
			criticalFailure = &alertCopy
		}
	}
	require.NotNil(t, criticalFailure, "persistent reclaim failure must raise a critical alert")
	require.ErrorContains(t, criticalFailure.Err, "close failure")

	require.NoError(t, coordinator.Shutdown(ctx))
}
