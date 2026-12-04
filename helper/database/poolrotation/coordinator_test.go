package poolrotation

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestCoordinator_ApplySameCredentialIsUnchanged(t *testing.T) {
	t.Parallel()

	var factoryCalls int32
	pool := &stubPool{}
	coordinator, err := New(Config{
		Provider: CredentialProviderFunc(func(context.Context) (Credential, error) {
			return Credential{}, nil
		}),
		Factory: func(_ context.Context, _ Credential) (Pool, error) {
			factoryCalls++
			return pool, nil
		},
		Alerter:         &recordingAlerter{},
		DrainTimeout:    0,
		CloseAttempts:   1,
		ShutdownTimeout: time.Second,
	})
	require.NoError(t, err)

	ctx := context.Background()
	credential := Credential{Generation: "v1", Username: "app", Password: "secret"}
	first, err := coordinator.Apply(ctx, credential, ReasonInitial)
	require.NoError(t, err)
	require.False(t, first.Unchanged)

	second, err := coordinator.Apply(ctx, credential, ReasonEvent)
	require.NoError(t, err)
	require.True(t, second.Unchanged)
	require.Equal(t, first.Current.ID, second.Current.ID)
	require.Equal(t, int32(1), factoryCalls)

	require.NoError(t, coordinator.Shutdown(ctx))
}

func TestCoordinator_AuthenticationErrorForcesRefreshAndRetries(t *testing.T) {
	t.Parallel()

	alerts := &recordingAlerter{}
	badPool := &stubPool{queryErr: errors.New("Error 1045 (28000): Access denied for user 'app'")}
	goodPool := &stubPool{}
	var providerCalls atomic.Int32

	coordinator, err := New(Config{
		Provider: CredentialProviderFunc(func(context.Context) (Credential, error) {
			providerCalls.Add(1)
			return Credential{Generation: "v2", Username: "app", Password: "new-secret"}, nil
		}),
		Factory: func(_ context.Context, credential Credential) (Pool, error) {
			if credential.Generation == "v1" {
				return badPool, nil
			}
			return goodPool, nil
		},
		Alerter:         alerts,
		DrainTimeout:    0,
		CloseAttempts:   1,
		ShutdownTimeout: time.Second,
	})
	require.NoError(t, err)

	ctx := context.Background()
	_, err = coordinator.Apply(ctx, Credential{Generation: "v1", Username: "app", Password: "old-secret"}, ReasonInitial)
	require.NoError(t, err)

	rows, err := coordinator.QueryContext(ctx, "SELECT 1")
	require.NoError(t, err)
	require.Nil(t, rows)
	require.Equal(t, int32(1), badPool.queryCalls.Load())
	require.Equal(t, int32(1), goodPool.queryCalls.Load())
	require.Equal(t, int32(1), providerCalls.Load())

	kinds := alerts.kinds()
	require.Contains(t, kinds, AlertAuthenticationDetected)

	require.NoError(t, coordinator.Shutdown(ctx))
}

func TestIsAuthenticationError(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{name: "mysql access denied", err: errors.New("Error 1045 (28000): Access denied"), want: true},
		{name: "postgres password", err: errors.New("FATAL: password authentication failed for user"), want: true},
		{name: "oracle", err: errors.New("ORA-01017: invalid username/password"), want: true},
		{name: "network", err: errors.New("dial tcp: connection refused"), want: false},
		{name: "nil", err: nil, want: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			require.Equal(t, tc.want, IsAuthenticationError(tc.err))
		})
	}
}
