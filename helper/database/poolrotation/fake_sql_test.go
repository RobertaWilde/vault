package poolrotation

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeSQLState struct {
	mu          sync.Mutex
	version     int
	credentials map[int]Credential
	allConns    []*fakeSQLConn
	openConns   map[*fakeSQLConn]struct{}
	connID      atomic.Int64
}

func newFakeSQLState() *fakeSQLState {
	return &fakeSQLState{
		version:     1,
		credentials: make(map[int]Credential),
		openConns:   make(map[*fakeSQLConn]struct{}),
	}
}

func (s *fakeSQLState) credentialLocked(version int) Credential {
	if credential, ok := s.credentials[version]; ok {
		return credential
	}
	credential := Credential{
		Generation: fmt.Sprintf("rotation-%d", version),
		Username:   "app_user",
		Password:   fmt.Sprintf("password-for-version-%d", version),
		LeaseID:    fmt.Sprintf("lease-%d", version),
	}
	s.credentials[version] = credential
	return credential
}

func (s *fakeSQLState) current() Credential {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.credentialLocked(s.version)
}

func (s *fakeSQLState) rotate() Credential {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.version++
	return s.credentialLocked(s.version)
}

func (s *fakeSQLState) authenticate(conn *fakeSQLConn) error {
	s.mu.Lock()
	current := s.credentialLocked(s.version)
	s.mu.Unlock()
	if conn.generation != current.Generation || conn.password != current.Password {
		return fmt.Errorf("Error 1045 (28000): Access denied for user %q (using password: YES)", current.Username)
	}
	return nil
}

func (s *fakeSQLState) addConn(conn *fakeSQLConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.allConns = append(s.allConns, conn)
	s.openConns[conn] = struct{}{}
}

func (s *fakeSQLState) closeConn(conn *fakeSQLConn) {
	conn.markClosed()
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.openConns, conn)
}

func (s *fakeSQLState) openConnectionsForGeneration(generation string) []*fakeSQLConn {
	s.mu.Lock()
	defer s.mu.Unlock()
	var connections []*fakeSQLConn
	for conn := range s.openConns {
		if conn.generation == generation {
			connections = append(connections, conn)
		}
	}
	return connections
}

func (s *fakeSQLState) allClosedForGeneration(generation string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, conn := range s.allConns {
		if conn.generation == generation && !conn.isClosed() {
			return false
		}
	}
	return true
}

func (s *fakeSQLState) allConnectionsClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.openConns) == 0
}

type fakeSQLDriver struct {
	state *fakeSQLState
}

func (d *fakeSQLDriver) Open(dsn string) (driver.Conn, error) {
	parts := strings.SplitN(dsn, "|", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return nil, errors.New("fake SQL DSN must be generation|password")
	}
	conn := &fakeSQLConn{
		id:         d.state.connID.Add(1),
		state:      d.state,
		generation: parts[0],
		password:   parts[1],
	}
	d.state.addConn(conn)
	return conn, nil
}

type fakeSQLConn struct {
	id         int64
	state      *fakeSQLState
	generation string
	password   string
	mu         sync.Mutex
	closed     bool
}

func (c *fakeSQLConn) Ping(context.Context) error {
	return c.state.authenticate(c)
}

func (c *fakeSQLConn) Prepare(string) (driver.Stmt, error) {
	return nil, driver.ErrSkip
}

func (c *fakeSQLConn) Begin() (driver.Tx, error) {
	return nil, driver.ErrSkip
}

func (c *fakeSQLConn) Close() error {
	c.state.closeConn(c)
	return nil
}

func (c *fakeSQLConn) markClosed() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
}

func (c *fakeSQLConn) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

func (c *fakeSQLConn) QueryContext(_ context.Context, _ string, _ []driver.NamedValue) (driver.Rows, error) {
	if c.isClosed() {
		return nil, driver.ErrBadConn
	}
	return &fakeSQLRows{generation: c.generation}, nil
}

type fakeSQLRows struct {
	generation string
	sent       bool
}

func (r *fakeSQLRows) Columns() []string {
	return []string{"generation"}
}

func (r *fakeSQLRows) Close() error {
	return nil
}

func (r *fakeSQLRows) Next(dest []driver.Value) error {
	if r.sent {
		return io.EOF
	}
	r.sent = true
	dest[0] = r.generation
	return nil
}

func registerFakeSQLDriver(t *testing.T, state *fakeSQLState) string {
	t.Helper()
	name := "poolrotation-fake-" + strconv.FormatInt(time.Now().UnixNano(), 10)
	sql.Register(name, &fakeSQLDriver{state: state})
	return name
}

func fakeSQLPoolFactory(driverName string) PoolFactory {
	return func(_ context.Context, credential Credential) (Pool, error) {
		db, err := sql.Open(driverName, credential.Generation+"|"+credential.Password)
		if err != nil {
			return nil, err
		}
		db.SetMaxOpenConns(8)
		db.SetMaxIdleConns(8)
		return db, nil
	}
}

func assertQueryGeneration(t *testing.T, pool Pool, expectedGeneration string) {
	t.Helper()
	rows, err := pool.QueryContext(context.Background(), "SELECT generation")
	require.NoError(t, err)
	defer rows.Close()

	require.True(t, rows.Next())
	var actual string
	require.NoError(t, rows.Scan(&actual))
	require.Equal(t, expectedGeneration, actual)
	require.False(t, rows.Next())
}

func populateIdleConnections(t *testing.T, db *sql.DB, count int) {
	t.Helper()
	connections := make([]*sql.Conn, 0, count)
	for range count {
		conn, err := db.Conn(context.Background())
		require.NoError(t, err)
		require.NoError(t, conn.PingContext(context.Background()))
		connections = append(connections, conn)
	}
	for _, conn := range connections {
		require.NoError(t, conn.Close())
	}
	require.Eventually(t, func() bool {
		return db.Stats().Idle >= count
	}, time.Second, 5*time.Millisecond)
}
