package poolrotation

import (
	"context"
	"database/sql"
	"strings"
	"time"
)

// SQLPoolConfig configures a database/sql pool for a credential generation.
type SQLPoolConfig struct {
	// DriverName is registered with database/sql, for example "pgx",
	// "postgres", "mysql" or "sqlserver".
	DriverName string
	// DSN builds the driver data source name for one credential. The callback
	// is responsible for driver-specific escaping and TLS options.
	DSN func(credential Credential) (string, error)

	MaxOpenConns    int
	MaxIdleConns    int
	ConnMaxLifetime time.Duration
	ConnMaxIdleTime time.Duration

	// Configure is called after sql.Open and before the coordinator's ping.
	Configure func(db *sql.DB)
}

// NewSQLPoolFactory returns a PoolFactory backed by database/sql. It is
// compatible with every database engine whose Vault plugin exposes a standard
// SQL driver, including PostgreSQL, MySQL, SQL Server and many others.
func NewSQLPoolFactory(config SQLPoolConfig) PoolFactory {
	return func(ctx context.Context, credential Credential) (Pool, error) {
		if config.DriverName == "" {
			return nil, ErrMissingSQLDriver
		}
		if config.DSN == nil {
			return nil, ErrMissingSQLDSN
		}
		dsn, err := config.DSN(credential)
		if err != nil {
			return nil, err
		}

		db, err := sql.Open(config.DriverName, dsn)
		if err != nil {
			return nil, err
		}

		if config.MaxOpenConns > 0 {
			db.SetMaxOpenConns(config.MaxOpenConns)
		}
		if config.MaxIdleConns > 0 {
			db.SetMaxIdleConns(config.MaxIdleConns)
		}
		if config.ConnMaxLifetime > 0 {
			db.SetConnMaxLifetime(config.ConnMaxLifetime)
		}
		if config.ConnMaxIdleTime > 0 {
			db.SetConnMaxIdleTime(config.ConnMaxIdleTime)
		}
		if config.Configure != nil {
			config.Configure(db)
		}

		return db, nil
	}
}

var (
	// ErrMissingSQLDriver indicates SQLPoolConfig.DriverName was not set.
	ErrMissingSQLDriver = NewConfigError("SQLPoolConfig.DriverName is required")
	// ErrMissingSQLDSN indicates SQLPoolConfig.DSN was not set.
	ErrMissingSQLDSN = NewConfigError("SQLPoolConfig.DSN is required")
)

type configError struct{ message string }

func (e *configError) Error() string { return e.message }

// NewConfigError creates a static configuration error.
func NewConfigError(message string) error {
	return &configError{message: message}
}

// Authentication error signatures covered across common SQL databases and
// drivers. Matching is intentionally conservative so transport errors do not
// trigger an unnecessary credential rotation.
var authenticationErrorFragments = []string{
	"access denied",
	"authentication failed",
	"authentication error",
	"invalid password",
	"password authentication failed",
	"invalid credentials",
	"credentials are invalid",
	"login failed for user",
	"login failed",
	"unauthorized",
	"ora-01017",
	"ora-28000",
	"sqlstate 28p01",
	"sqlstate 28000",
	"error 1045",
	"mysql 1045",
	"pg: authentication",
}

// IsAuthenticationError reports whether err looks like a database credential
// rejection rather than a network or query failure.
func IsAuthenticationError(err error) bool {
	if err == nil {
		return false
	}
	message := strings.ToLower(err.Error())
	for _, fragment := range authenticationErrorFragments {
		if strings.Contains(message, fragment) {
			return true
		}
	}
	return false
}
