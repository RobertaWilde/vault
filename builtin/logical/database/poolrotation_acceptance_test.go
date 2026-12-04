package database

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hashicorp/vault/helper/database/poolrotation"
	v5 "github.com/hashicorp/vault/sdk/database/dbplugin/v5"
	"github.com/hashicorp/vault/sdk/logical"
	"github.com/hashicorp/vault/sdk/queue"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
)

type poolRotationAcceptanceAlerter struct {
	mu     sync.Mutex
	alerts []poolrotation.Alert
}

func (a *poolRotationAcceptanceAlerter) Alert(_ context.Context, alert poolrotation.Alert) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.alerts = append(a.alerts, alert)
}

func (a *poolRotationAcceptanceAlerter) snapshot() []poolrotation.Alert {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]poolrotation.Alert(nil), a.alerts...)
}

type poolRotationAcceptancePool struct {
	closeCalls atomic.Int32
	closed     atomic.Bool
}

func (p *poolRotationAcceptancePool) PingContext(context.Context) error { return nil }

func (p *poolRotationAcceptancePool) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	return nil, nil
}

func (p *poolRotationAcceptancePool) QueryRowContext(context.Context, string, ...any) *sql.Row {
	return nil
}

func (p *poolRotationAcceptancePool) ExecContext(context.Context, string, ...any) (sql.Result, error) {
	return nil, nil
}

func (p *poolRotationAcceptancePool) Close() error {
	p.closeCalls.Add(1)
	p.closed.Store(true)
	return nil
}

func (p *poolRotationAcceptancePool) Stats() sql.DBStats { return sql.DBStats{} }

// TestAcceptance_DatabaseEngineThreeRotationsDrivesPoolCoordinator exercises
// the real built-in database backend static-role rotation path three times and
// verifies that the pool coordinator swaps and reclaims every generation.
func TestAcceptance_DatabaseEngineThreeRotationsDrivesPoolCoordinator(t *testing.T) {
	ctx := context.Background()
	backend, storage, mockDB := getBackend(t)
	defer backend.Cleanup(ctx)
	configureDBMount(t, storage)

	roleName := "pool-rotation-acceptance"
	createRoleWithData(t, backend, storage, mockDB, roleName, map[string]interface{}{
		"username":        roleName,
		"db_name":         mockv5,
		"rotation_period": "1h",
	})

	provider := poolrotation.CredentialProviderFunc(func(requestCtx context.Context) (poolrotation.Credential, error) {
		response, err := backend.HandleRequest(requestCtx, &logical.Request{
			Operation: logical.ReadOperation,
			Path:      "static-creds/" + roleName,
			Storage:   storage,
		})
		if err != nil {
			return poolrotation.Credential{}, err
		}
		if response == nil || response.IsError() {
			return poolrotation.Credential{}, fmt.Errorf("static-creds read returned error response: %#v", response)
		}
		username, ok := response.Data["username"].(string)
		require.True(t, ok)
		password, ok := response.Data["password"].(string)
		require.True(t, ok)
		return poolrotation.Credential{Username: username, Password: password}, nil
	})

	alerter := &poolRotationAcceptanceAlerter{}
	var poolsMu sync.Mutex
	var pools []*poolRotationAcceptancePool
	factory := func(_ context.Context, _ poolrotation.Credential) (poolrotation.Pool, error) {
		pool := &poolRotationAcceptancePool{}
		poolsMu.Lock()
		pools = append(pools, pool)
		poolsMu.Unlock()
		return pool, nil
	}

	coordinator, err := poolrotation.New(poolrotation.Config{
		Provider:             provider,
		Factory:              factory,
		Alerter:              alerter,
		DrainTimeout:         0,
		CloseAttempts:        1,
		CloseRetryInterval:   time.Millisecond,
		ReclaimRetryInterval: time.Hour,
		ShutdownTimeout:      2 * time.Second,
		PingTimeout:          time.Second,
	})
	require.NoError(t, err)

	require.NoError(t, coordinator.Initialize(ctx))
	poolsMu.Lock()
	require.Len(t, pools, 1)
	poolsMu.Unlock()

	previousPassword := coordinator.Current().Credential.Password
	for rotation := 1; rotation <= 3; rotation++ {
		rotateRole(t, backend, storage, mockDB, roleName)

		report, err := coordinator.Notify(ctx)
		require.NoError(t, err)
		require.False(t, report.Unchanged)
		require.NotEqual(t, previousPassword, report.Current.Credential.Password)

		oldPool, ok := report.Previous.Pool.(*poolRotationAcceptancePool)
		require.True(t, ok)
		require.NoError(t, coordinator.WaitGenerationClosed(ctx, report.Previous.ID, 2*time.Second))
		require.True(t, oldPool.closed.Load())

		previousPassword = report.Current.Credential.Password
	}

	poolsMu.Lock()
	require.Len(t, pools, 4)
	oldPools := append([]*poolRotationAcceptancePool(nil), pools[:3]...)
	activePool := pools[3]
	poolsMu.Unlock()

	for _, oldPool := range oldPools {
		require.True(t, oldPool.closed.Load())
		require.Equal(t, int32(1), oldPool.closeCalls.Load())
	}
	require.False(t, activePool.closed.Load())
	require.Empty(t, alerter.snapshot())

	require.NoError(t, coordinator.Shutdown(ctx))
	require.True(t, activePool.closed.Load())
}

func TestAcceptance_DatabaseRotateEventContainsGenerationMetadata(t *testing.T) {
	ctx := context.Background()
	config := logical.TestBackendConfig()
	config.StorageView = &logical.InmemStorage{}
	eventSender := logical.NewMockEventSender()
	config.EventsSender = eventSender

	backend := Backend(config)
	require.NoError(t, backend.Setup(ctx, config))
	defer backend.Cleanup(ctx)
	backend.schedule = &TestSchedule{}
	backend.credRotationQueue = queue.New()
	backend.populateQueue(ctx, config.StorageView)
	mockDB := setupMockDB(backend)
	configureDBMount(t, config.StorageView)

	roleName := "pool-rotation-event-metadata"
	createRoleWithData(t, backend, config.StorageView, mockDB, roleName, map[string]interface{}{
		"username":        roleName,
		"db_name":         mockv5,
		"rotation_period": "1h",
	})

	item, err := backend.credRotationQueue.Pop()
	require.NoError(t, err)
	item.Priority = time.Now().Add(-time.Second).Unix()
	require.NoError(t, backend.pushItem(item))

	mockDB.On("UpdateUser", mock.Anything, mock.Anything).
		Return(v5.UpdateUserResponse{}, nil).
		Once()

	require.True(t, backend.rotateCredential(ctx, config.StorageView))

	var rotateEvent *logical.EventData
	for _, event := range eventSender.Events {
		if event.Type == "database/rotate" {
			rotateEvent = event.Event
		}
	}
	require.NotNil(t, rotateEvent, "expected successful database/rotate event")
	require.NotNil(t, rotateEvent.Metadata)
	require.Equal(t, roleName, rotateEvent.Metadata.Fields["name"].GetStringValue())
	require.Equal(t, roleName, rotateEvent.Metadata.Fields["username"].GetStringValue())
	require.NotEmpty(t, rotateEvent.Metadata.Fields["rotation_at"].GetStringValue())
	require.NotEmpty(t, rotateEvent.Metadata.Fields["credential_generation"].GetStringValue())
}
