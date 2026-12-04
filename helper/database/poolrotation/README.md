# Database credential pool rotation

`package poolrotation` links Vault database secrets engine credential
rotation to an application-owned connection pool. Vault issues or rotates
database credentials and emits rotation events; this coordinator opens a
verified pool for each credential generation, switches traffic to the new
pool before reclaiming the previous one, and retries/alarms when old-pool
reclamation fails.

## Lifecycle

1. `VaultCredentialProvider` reads `database/creds/:role` or
   `database/static-creds/:role` and maps the Vault response to
   `Credential`.
2. `PoolFactory` opens a pool, typically via `NewSQLPoolFactory` and
   `database/sql`.
3. The coordinator pings the new pool, atomically makes it current, and
   starts asynchronous reclamation of the previous generation.
4. Reclamation polls `sql.DBStats().InUse` for a graceful drain window, then
   calls `Close`. Close failures use exponential backoff; after the fast
   burst, an optional `ForceCloser` fallback and a long retry loop continue.
5. Every reclaim failure is delivered to the configured `Alerter`; exhausted
   retries and force-close failures raise `AlertCritical`.
6. Explicit `Notify` is the event/SIGHUP entry point. `Start` runs a polling
   fallback. `QueryContext`/`ExecContext` classify access-denied errors, force
   a credential refresh and retry once on the new pool.

## Example

```go
provider := &poolrotation.VaultCredentialProvider{
    Client: vaultClient,
    Path:   "database/static-creds/orders",
}

factory := poolrotation.NewSQLPoolFactory(poolrotation.SQLPoolConfig{
    DriverName: "pgx",
    DSN: func(credential poolrotation.Credential) (string, error) {
        return fmt.Sprintf("postgres://%s:%s@db:5432/orders?sslmode=require",
            url.QueryEscape(credential.Username),
            url.QueryEscape(credential.Password)), nil
    },
    MaxOpenConns: 20,
    MaxIdleConns: 10,
})

coordinator, err := poolrotation.New(poolrotation.Config{
    Provider:   provider,
    Factory:    factory,
    Alerter:    myPagerAlerter,
    PollInterval: 30 * time.Second,
    DrainTimeout: 5 * time.Second,
})
if err != nil {
    return err
}
if err := coordinator.Initialize(ctx); err != nil {
    return err
}

// Call this from a Vault event subscriber, file-watch callback or SIGHUP handler.
if _, err := coordinator.Notify(ctx); err != nil {
    log.Error("credential rotation notification failed", "error", err)
}

rows, err := coordinator.QueryContext(ctx, "SELECT id FROM orders LIMIT 1")
```

The package is driver-agnostic through `Pool` and works with the same SQL
drivers used by Vault's built-in database engines.

## Acceptance

```bash
bash artifacts/vault-pool-rotation-acceptance.sh
```

The gate includes `TestAcceptance_ThreeRotationsInvalidateOldPools`, which
performs three rotations against a tracking fake SQL driver and asserts that
all previous-generation physical connections close within the threshold while
queries continue on the newest generation.
