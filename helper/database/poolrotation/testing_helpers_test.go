package poolrotation

import (
	"context"
	"database/sql"
	"fmt"
	"sync"
	"sync/atomic"
)

type recordingAlerter struct {
	mu     sync.Mutex
	alerts []Alert
}

func (a *recordingAlerter) Alert(_ context.Context, alert Alert) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.alerts = append(a.alerts, alert)
}

func (a *recordingAlerter) snapshot() []Alert {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]Alert(nil), a.alerts...)
}

func (a *recordingAlerter) kinds() []string {
	alerts := a.snapshot()
	kinds := make([]string, 0, len(alerts))
	for _, alert := range alerts {
		kinds = append(kinds, alert.Kind)
	}
	return kinds
}

type stubPool struct {
	pingErr    error
	queryErr   error
	execErr    error
	closeErr   error
	stats      sql.DBStats
	queryCalls atomic.Int32
	execCalls  atomic.Int32
	closeCalls atomic.Int32
	forceCalls atomic.Int32

	mu              sync.Mutex
	failCloseTimes  int
	alwaysFailClose bool
	failForce       bool
	closed          bool
}

func (p *stubPool) PingContext(context.Context) error {
	return p.pingErr
}

func (p *stubPool) QueryContext(context.Context, string, ...any) (*sql.Rows, error) {
	p.queryCalls.Add(1)
	return nil, p.queryErr
}

func (p *stubPool) QueryRowContext(context.Context, string, ...any) *sql.Row {
	return nil
}

func (p *stubPool) ExecContext(context.Context, string, ...any) (sql.Result, error) {
	p.execCalls.Add(1)
	return nil, p.execErr
}

func (p *stubPool) Stats() sql.DBStats {
	return p.stats
}

func (p *stubPool) Close() error {
	p.closeCalls.Add(1)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.alwaysFailClose || p.closeCalls.Load() <= int32(p.failCloseTimes) {
		return fmt.Errorf("stub pool close failure call %d", p.closeCalls.Load())
	}
	p.closed = true
	return p.closeErr
}

func (p *stubPool) ForceClose() error {
	p.forceCalls.Add(1)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.failForce {
		return fmt.Errorf("stub force close failure")
	}
	p.closed = true
	return nil
}

func (p *stubPool) isClosed() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closed
}
