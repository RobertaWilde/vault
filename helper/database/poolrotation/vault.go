package poolrotation

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/vault/api"
)

// VaultCredentialProvider reads the current credential from a Vault database
// secrets engine path. It supports both dynamic credentials
// (`database/creds/:role`) and static role credentials
// (`database/static-creds/:role`).
type VaultCredentialProvider struct {
	// Client is an authenticated Vault API client.
	Client *api.Client
	// Path is the database credential read path without the /v1 prefix,
	// for example "database/static-creds/orders" or "database/creds/reports".
	Path string
}

// FetchCredential reads and maps a Vault database secret response.
func (p *VaultCredentialProvider) FetchCredential(ctx context.Context) (Credential, error) {
	if p == nil || p.Client == nil {
		return Credential{}, fmt.Errorf("poolrotation: VaultCredentialProvider.Client is required")
	}
	if p.Path == "" {
		return Credential{}, fmt.Errorf("poolrotation: VaultCredentialProvider.Path is required")
	}
	secret, err := p.Client.Logical().ReadWithContext(ctx, p.Path)
	if err != nil {
		return Credential{}, fmt.Errorf("read Vault database credential %q: %w", p.Path, err)
	}
	if secret == nil {
		return Credential{}, fmt.Errorf("Vault database credential path %q returned no secret", p.Path)
	}
	return CredentialFromVaultSecret(secret), nil
}

// CredentialFromVaultSecret maps the stable response fields produced by the
// built-in database secrets engine.
func CredentialFromVaultSecret(secret *api.Secret) Credential {
	if secret == nil {
		return Credential{}
	}
	data := secret.Data
	credential := Credential{
		Username: stringFromData(data, "username"),
		Password: stringFromData(data, "password"),
		LeaseID:  secret.LeaseID,
	}

	if rotationAt := stringFromData(data, "last_vault_rotation"); rotationAt != "" {
		credential.Generation = rotationAt
		if parsed, err := time.Parse(time.RFC3339Nano, rotationAt); err == nil {
			credential.ExpiresAt = parsed
		}
	} else if secret.LeaseID != "" {
		credential.Generation = secret.LeaseID
	}

	if secret.LeaseDuration > 0 {
		credential.ExpiresAt = time.Now().Add(time.Duration(secret.LeaseDuration) * time.Second)
	} else if ttl := durationFromData(data, "ttl"); ttl > 0 {
		credential.ExpiresAt = time.Now().Add(ttl)
	}

	return credential
}

func stringFromData(data map[string]any, key string) string {
	if data == nil {
		return ""
	}
	switch value := data[key].(type) {
	case string:
		return value
	case []byte:
		return string(value)
	default:
		return ""
	}
}

func durationFromData(data map[string]any, key string) time.Duration {
	if data == nil {
		return 0
	}
	switch value := data[key].(type) {
	case int:
		return time.Duration(value) * time.Second
	case int64:
		return time.Duration(value) * time.Second
	case float64:
		return time.Duration(value) * time.Second
	case jsonNumber:
		if parsed, err := value.Int64(); err == nil {
			return time.Duration(parsed) * time.Second
		}
	case string:
		if parsed, err := time.ParseDuration(value); err == nil {
			return parsed
		}
	}
	return 0
}

type jsonNumber interface {
	Int64() (int64, error)
}
