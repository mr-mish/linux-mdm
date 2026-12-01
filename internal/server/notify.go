package server

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// Notifier tells every gateway node that a tenant's desired state changed,
// so each node can push fresh bundles to the devices connected to it.
type Notifier interface {
	Publish(ctx context.Context, tenantID string) error
	// Subscribe calls fn for every published tenant until ctx ends.
	Subscribe(ctx context.Context, fn func(tenantID string))
}

// LocalNotifier delivers within one process (single node, tests).
type LocalNotifier struct {
	mu   sync.Mutex
	subs []func(string)
}

func (n *LocalNotifier) Publish(_ context.Context, tenantID string) error {
	n.mu.Lock()
	subs := append([]func(string){}, n.subs...)
	n.mu.Unlock()
	for _, fn := range subs {
		go fn(tenantID)
	}
	return nil
}

func (n *LocalNotifier) Subscribe(ctx context.Context, fn func(string)) {
	n.mu.Lock()
	n.subs = append(n.subs, fn)
	idx := len(n.subs) - 1
	n.mu.Unlock()
	go func() {
		<-ctx.Done()
		n.mu.Lock()
		n.subs[idx] = func(string) {}
		n.mu.Unlock()
	}()
}

// AllTenants tells subscribers to resync every connected device.
const AllTenants = "*"

// PGChannel is the Postgres NOTIFY channel.
const PGChannel = "linux_mdm_changes"

// PGNotifier fans out through Postgres LISTEN/NOTIFY, so it works across
// gateway nodes with no extra infrastructure.
type PGNotifier struct {
	Pool *pgxpool.Pool
	Log  *slog.Logger
}

func (n *PGNotifier) Publish(ctx context.Context, tenantID string) error {
	_, err := n.Pool.Exec(ctx, `SELECT pg_notify($1, $2)`, PGChannel, tenantID)
	return err
}

func (n *PGNotifier) Subscribe(ctx context.Context, fn func(string)) {
	log := n.Log
	if log == nil {
		log = slog.Default()
	}
	ready := make(chan struct{})
	go func() {
		once := sync.Once{}
		first := true
		for ctx.Err() == nil {
			err := n.listen(ctx, fn, func() {
				once.Do(func() { close(ready) })
				if !first {
					// Notifications may have been missed while disconnected.
					fn(AllTenants)
				}
				first = false
			})
			if ctx.Err() != nil {
				return
			}
			log.Warn("postgres listener lost, reconnecting", "err", err)
			select {
			case <-ctx.Done():
			case <-time.After(2 * time.Second):
			}
		}
	}()
	select {
	case <-ready:
	case <-time.After(5 * time.Second):
	}
}

func (n *PGNotifier) listen(ctx context.Context, fn func(string), ready func()) error {
	conn, err := n.Pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "LISTEN "+PGChannel); err != nil {
		return err
	}
	ready()
	for {
		note, err := conn.Conn().WaitForNotification(ctx)
		if err != nil {
			// Don't return a connection in LISTEN state to the pool.
			conn.Conn().Close(context.Background())
			return err
		}
		fn(note.Payload)
	}
}
