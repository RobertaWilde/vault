package poolrotation

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hashicorp/vault/api"
	"github.com/stretchr/testify/require"
)

func TestVaultCredentialProvider_StaticAndDynamicResponses(t *testing.T) {
	t.Parallel()

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/database/static-creds/orders", func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, http.MethodGet, r.Method)
		require.Equal(t, "test-token", r.Header.Get("X-Vault-Token"))
		writeJSON(t, w, map[string]any{
			"data": map[string]any{
				"username":            "orders-static",
				"password":            "rotated-static-password",
				"last_vault_rotation": "2026-12-05T01:02:03Z",
				"ttl":                 float64(3600),
			},
		})
	})
	mux.HandleFunc("/v1/database/creds/reports", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(t, w, map[string]any{
			"lease_id":       "database/creds/reports/lease-123",
			"lease_duration": 300,
			"renewable":      true,
			"data": map[string]any{
				"username": "v-reports-user",
				"password": "dynamic-password",
			},
		})
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	client, err := api.NewClient(&api.Config{Address: server.URL})
	require.NoError(t, err)
	client.SetToken("test-token")

	staticProvider := &VaultCredentialProvider{Client: client, Path: "database/static-creds/orders"}
	staticCredential, err := staticProvider.FetchCredential(context.Background())
	require.NoError(t, err)
	require.Equal(t, "orders-static", staticCredential.Username)
	require.Equal(t, "rotated-static-password", staticCredential.Password)
	require.Equal(t, "2026-12-05T01:02:03Z", staticCredential.Generation)
	require.WithinDuration(t, time.Now().Add(time.Hour), staticCredential.ExpiresAt, 5*time.Second)

	dynamicProvider := &VaultCredentialProvider{Client: client, Path: "database/creds/reports"}
	dynamicCredential, err := dynamicProvider.FetchCredential(context.Background())
	require.NoError(t, err)
	require.Equal(t, "v-reports-user", dynamicCredential.Username)
	require.Equal(t, "dynamic-password", dynamicCredential.Password)
	require.Equal(t, "database/creds/reports/lease-123", dynamicCredential.Generation)
	require.Equal(t, "database/creds/reports/lease-123", dynamicCredential.LeaseID)
	require.WithinDuration(t, time.Now().Add(5*time.Minute), dynamicCredential.ExpiresAt, 5*time.Second)
}

func TestCredentialFromVaultSecret_Empty(t *testing.T) {
	t.Parallel()
	require.Equal(t, Credential{}, CredentialFromVaultSecret(nil))
}

func writeJSON(t *testing.T, w http.ResponseWriter, value any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	require.NoError(t, json.NewEncoder(w).Encode(value))
}
