package agent

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/protocol"
)

// fakeDomain applies instantly and counts removals.
type fakeDomain struct {
	name    string
	removed int
	fail    bool
}

func (f *fakeDomain) Domain() string                                       { return f.name }
func (f *fakeDomain) Check(context.Context, json.RawMessage) plugin.Result { return plugin.Ok() }
func (f *fakeDomain) Apply(context.Context, json.RawMessage) plugin.Result { return plugin.Ok() }
func (f *fakeDomain) StatusItems(context.Context) map[string]any           { return nil }
func (f *fakeDomain) Remove(context.Context) plugin.Result {
	if f.fail {
		return plugin.Fail("busy")
	}
	f.removed++
	return plugin.Ok()
}

func configBundle(e *Engine, enforcement string, domains ...string) {
	b := &protocol.Bundle{}
	for _, d := range domains {
		b.Items = append(b.Items, protocol.BundleItem{Enforcement: enforcement, Declaration: declaration.Declaration{
			Identifier: "com.x." + d, Type: declaration.TypeConfiguration, Version: 1,
			Payload: json.RawMessage(`{"domain":"` + d + `","settings":{}}`),
		}})
	}
	e.mu.Lock()
	e.bundle = b
	e.mu.Unlock()
}

func TestUnassignedProfileIsRemoved(t *testing.T) {
	ssh, lock := &fakeDomain{name: "a.ssh"}, &fakeDomain{name: "a.lock"}
	newEngine := func(dir string) *Engine {
		e, err := NewEngine(&Engine{Dir: dir, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Plugins: map[string]plugin.Plugin{"a.ssh": ssh, "a.lock": lock}})
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	ctx := context.Background()
	dir := t.TempDir()
	e := newEngine(dir)

	// Report-only profiles never changed the host, so nothing is removed.
	configBundle(e, "report", "a.lock")
	e.Reconcile(ctx)
	configBundle(e, "report")
	e.Reconcile(ctx)
	if lock.removed != 0 {
		t.Fatalf("report-only domain removed")
	}

	configBundle(e, "remediate", "a.ssh", "a.lock")
	e.Reconcile(ctx)
	configBundle(e, "remediate", "a.ssh")
	e.Reconcile(ctx)
	if lock.removed != 1 || ssh.removed != 0 {
		t.Fatalf("removed ssh=%d lock=%d", ssh.removed, lock.removed)
	}
	// Once removed it is forgotten, not removed again.
	e.Reconcile(ctx)
	if lock.removed != 1 {
		t.Fatalf("lock removed %d times", lock.removed)
	}

	// The list survives a restart, and a failed removal is retried.
	ssh.fail = true
	e2 := newEngine(dir)
	configBundle(e2, "remediate")
	e2.Reconcile(ctx)
	if ssh.removed != 0 {
		t.Fatal("failed removal counted")
	}
	ssh.fail = false
	e2.Reconcile(ctx)
	if ssh.removed != 1 {
		t.Fatalf("ssh removed %d times after retry", ssh.removed)
	}
}
