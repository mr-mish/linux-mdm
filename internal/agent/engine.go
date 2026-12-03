package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/store"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const (
	fileBundle = "bundle.json"
	fileSeen   = "seen-versions.json"
	// fileManaged lists the domains whose settings this agent applied, so
	// it can take them off again when their profile leaves the device.
	fileManaged = "managed-domains.json"
)

// Engine holds the device's signed desired state, reconciles it with the
// host through plugins, and produces status reports. It keeps enforcing
// the last good bundle while offline.
type Engine struct {
	Dir      string
	DeviceID string
	Verifier *signing.Verifier
	Plugins  map[string]plugin.Plugin
	// Facts returns base inventory items (OS, kernel, ...).
	Facts         func() map[string]any
	Interval      time.Duration // periodic reconcile; default 5m
	SnapshotEvery time.Duration // full inventory snapshot; default 24h
	Log           *slog.Logger
	// RunScript runs extension attribute scripts. Defaults to running
	// them on the host.
	RunScript ScriptRunner

	// Host is what policy payloads act on. Defaults to the real host.
	Host sys.Host
	// Policy trigger sources. Each is optional; nil turns its trigger off.
	// BootID returns the current boot's ID (startup trigger), Sessions the
	// logged-in user sessions by ID (login trigger), NetState a summary of
	// network addresses (network trigger) and ConsoleUser the user at the
	// console ($3 for scripts).
	BootID      func() string
	Sessions    func() map[string]string
	NetState    func() string
	ConsoleUser func() string
	// Prompt shows policy messages to the logged-in user; nil runs
	// policies without asking.
	Prompt Prompter
	// Network reports addresses and whether a wired connection is up, for
	// policy network limits.
	Network func() NetInfo
	// EnrolledAt is when the device enrolled, for the enrollment trigger.
	// Defaults to the time of the enrollment file in Dir.
	EnrolledAt time.Time

	pol        policyState
	ss         selfServiceState
	rerunAttrs atomic.Bool

	mu        sync.Mutex
	bundle    *protocol.Bundle
	seen      map[string]uint64
	statuses  []protocol.DeclarationStatus
	items     map[string]json.RawMessage
	sentItems map[string]string
	needFull  bool
	lastFull  time.Time
	pending   *protocol.StatusReport
	attrs     map[string]attrResult // extension attributes, by name
	managed   map[string]bool       // domains applied under remediate

	kick  chan struct{}
	ready chan struct{}

	// runMu serialises reconciles with Retire; stopped ends enforcement.
	runMu   sync.Mutex
	stopped bool
}

// NewEngine creates an engine and loads any stored bundle.
func NewEngine(e *Engine) (*Engine, error) {
	if e.Interval == 0 {
		e.Interval = 5 * time.Minute
	}
	if e.SnapshotEvery == 0 {
		e.SnapshotEvery = 24 * time.Hour
	}
	if e.Log == nil {
		e.Log = slog.Default()
	}
	if e.Facts == nil {
		e.Facts = func() map[string]any { return nil }
	}
	if e.RunScript == nil {
		e.RunScript = RunScript(e.Dir)
	}
	e.seen = map[string]uint64{}
	e.sentItems = map[string]string{}
	e.kick = make(chan struct{}, 1)
	e.ready = make(chan struct{}, 1)
	e.needFull = true
	e.pol.kick = make(chan struct{}, 1)
	e.pol.events = make(chan string, 16)
	if e.EnrolledAt.IsZero() {
		if st, err := os.Stat(filepath.Join(e.Dir, fileState)); err == nil {
			e.EnrolledAt = st.ModTime()
		}
	}
	e.managed = map[string]bool{}
	if err := signing.ReadJSON(filepath.Join(e.Dir, fileManaged), &e.managed); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", fileManaged, err)
	}
	if err := signing.ReadJSON(filepath.Join(e.Dir, fileSeen), &e.seen); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read %s: %w", fileSeen, err)
	}
	var env signing.Envelope
	switch err := signing.ReadJSON(filepath.Join(e.Dir, fileBundle), &env); {
	case err == nil:
		b, err := e.open(&env)
		if err != nil {
			// Never act on a stored bundle that no longer verifies.
			e.Log.Error("stored bundle rejected; waiting for the server", "err", err)
		} else {
			e.bundle = b
		}
	case !errors.Is(err, os.ErrNotExist):
		return nil, err
	}
	return e, nil
}

func (e *Engine) open(env *signing.Envelope) (*protocol.Bundle, error) {
	payload, err := e.Verifier.Open(env)
	if err != nil {
		return nil, err
	}
	var b protocol.Bundle
	if err := json.Unmarshal(payload, &b); err != nil {
		return nil, fmt.Errorf("decode bundle: %w", err)
	}
	if b.Manifest.DeviceID != e.DeviceID || b.Manifest.TenantID != e.Verifier.TenantID {
		return nil, fmt.Errorf("bundle is for device %s/%s", b.Manifest.TenantID, b.Manifest.DeviceID)
	}
	if len(b.Items) != len(b.Manifest.Declarations) {
		return nil, errors.New("bundle items do not match manifest")
	}
	for i, it := range b.Items {
		ref := b.Manifest.Declarations[i]
		tok, err := it.ComputeServerToken()
		if err != nil || it.Identifier != ref.Identifier || it.Version != ref.Version || tok != ref.ServerToken {
			return nil, fmt.Errorf("declaration %s does not match its manifest entry", it.Identifier)
		}
	}
	return &b, nil
}

// Accept verifies a bundle from the server, stores it and triggers a
// reconcile. A bundle that fails verification or rolls a declaration back
// to an older version is rejected and the last good state is kept.
func (e *Engine) Accept(raw json.RawMessage) error {
	var env signing.Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("decode envelope: %w", err)
	}
	b, err := e.open(&env)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := declaration.CheckVersions(e.seen, &b.Manifest); err != nil {
		return err
	}
	for _, r := range b.Manifest.Declarations {
		if r.Version > e.seen[r.Identifier] {
			e.seen[r.Identifier] = r.Version
		}
	}
	if err := signing.WriteJSON(filepath.Join(e.Dir, fileBundle), &env, 0o600); err != nil {
		return err
	}
	if err := signing.WriteJSON(filepath.Join(e.Dir, fileSeen), e.seen, 0o600); err != nil {
		return err
	}
	e.bundle = b
	e.Kick()
	select {
	case e.pol.kick <- struct{}{}:
	default:
	}
	return nil
}

// Kick schedules a reconcile.
func (e *Engine) Kick() {
	select {
	case e.kick <- struct{}{}:
	default:
	}
}

// Connected marks that the next report must be a full one, so nothing
// queued while offline is lost.
func (e *Engine) Connected() {
	e.mu.Lock()
	e.needFull = true
	e.mu.Unlock()
	e.Kick()
}

// Ready signals that a status report is waiting.
func (e *Engine) Ready() <-chan struct{} { return e.ready }

// Requeue puts back the policy runs of a report that could not be sent.
// Everything else in it is resent with the next full report.
func (e *Engine) Requeue(r *protocol.StatusReport) {
	if r == nil || len(r.PolicyRuns) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.pending == nil {
		e.pending = &protocol.StatusReport{PolicyRuns: r.PolicyRuns}
		return
	}
	e.pending.PolicyRuns = append(slices.Clone(r.PolicyRuns), e.pending.PolicyRuns...)
}

// TakeReport returns the pending report, if any.
func (e *Engine) TakeReport() *protocol.StatusReport {
	e.mu.Lock()
	defer e.mu.Unlock()
	r := e.pending
	e.pending = nil
	return r
}

// Run reconciles on every kick and every Interval until ctx ends.
func (e *Engine) Run(ctx context.Context) {
	t := time.NewTicker(e.Interval)
	defer t.Stop()
	// Return only once the policy loop has stopped, so nothing writes to
	// the state folder after Run returns.
	policiesDone := make(chan struct{})
	go func() { e.runPolicyLoop(ctx); close(policiesDone) }()
	e.Kick()
	for {
		select {
		case <-ctx.Done():
			<-policiesDone
			return
		case <-e.kick:
		case <-t.C:
		}
		e.Reconcile(ctx)
	}
}

// Reconcile checks every declaration, remediates drift where the profile
// says so, and queues a status report.
func (e *Engine) Reconcile(ctx context.Context) {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	if e.stopped {
		return
	}
	e.mu.Lock()
	b := e.bundle
	e.mu.Unlock()

	var statuses []protocol.DeclarationStatus
	if b != nil {
		for _, it := range b.Items {
			r := e.reconcileOne(ctx, it)
			st := protocol.DeclarationStatus{Identifier: it.Identifier, Version: it.Version, Reason: r.Reason}
			switch r.State {
			case plugin.OK:
				st.State = protocol.StateApplied
			case plugin.Drifted:
				st.State = protocol.StateDrifted
			case plugin.Unsupported:
				st.State = protocol.StateUnsupported
			default:
				st.State = protocol.StateFailed
			}
			statuses = append(statuses, st)
		}
		e.removeUnassigned(ctx, b)
	}

	items := map[string]json.RawMessage{}
	add := func(m map[string]any) {
		for k, v := range m {
			if raw, err := json.Marshal(v); err == nil {
				items[k] = raw
			}
		}
	}
	add(e.Facts())
	names := make([]string, 0, len(e.Plugins))
	for n := range e.Plugins {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		add(e.Plugins[n].StatusItems(ctx))
	}
	if b != nil {
		add(e.attributeItems(ctx, b.Items))
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	full := e.needFull || time.Since(e.lastFull) >= e.SnapshotEvery
	changedStatus := full || !sameStatuses(e.statuses, statuses)
	e.statuses = statuses
	e.items = items
	rep := &protocol.StatusReport{Full: full}
	if changedStatus {
		rep.Declarations = statuses
	}
	for k, v := range items {
		if full || e.sentItems[k] != string(v) {
			if rep.Items == nil {
				rep.Items = map[string]json.RawMessage{}
			}
			rep.Items[k] = v
			e.sentItems[k] = string(v)
		}
	}
	if full {
		e.needFull = false
		e.lastFull = time.Now()
	}
	if len(rep.Declarations) == 0 && len(rep.Items) == 0 && !full {
		return
	}
	e.pending = mergeReports(e.pending, rep)
	select {
	case e.ready <- struct{}{}:
	default:
	}
}

func (e *Engine) reconcileOne(ctx context.Context, it protocol.BundleItem) plugin.Result {
	switch it.Type {
	case declaration.TypeConfiguration:
	case declaration.TypeManagement:
		return plugin.Ok()
	default:
		return plugin.NotSupported("%s declarations are not supported by this agent yet", it.Type)
	}
	cfg, err := plugin.ParseConfig(it.Payload)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	p, ok := e.Plugins[cfg.Domain]
	if !ok {
		return plugin.NotSupported("no plugin for %s", cfg.Domain)
	}
	r := p.Check(ctx, cfg.Settings)
	if r.State == plugin.Drifted && it.Enforcement == store.EnforceRemediate {
		e.Log.Info("remediating drift", "declaration", it.Identifier, "reason", r.Reason)
		r = p.Apply(ctx, cfg.Settings)
		if r.State != plugin.OK {
			e.Log.Warn("remediation incomplete", "declaration", it.Identifier, "state", r.State, "reason", r.Reason)
		}
	}
	return r
}

// removeUnassigned takes off the settings of every domain this agent
// applied that the bundle no longer has, as Jamf does when a profile
// leaves a computer's scope. Plugins without a Remover leave the host as
// it is (their catalog entry says so). A failed removal is tried again at
// the next reconcile.
func (e *Engine) removeUnassigned(ctx context.Context, b *protocol.Bundle) {
	want := map[string]bool{}
	for _, it := range b.Items {
		if it.Type != declaration.TypeConfiguration {
			continue
		}
		if cfg, err := plugin.ParseConfig(it.Payload); err == nil {
			want[cfg.Domain] = true
			if it.Enforcement == store.EnforceRemediate && e.Plugins[cfg.Domain] != nil && !e.managed[cfg.Domain] {
				e.managed[cfg.Domain] = true
				e.saveManaged()
			}
		}
	}
	for _, d := range slices.Sorted(maps.Keys(e.managed)) {
		if want[d] {
			continue
		}
		if r, ok := e.Plugins[d].(plugin.Remover); ok {
			if res := r.Remove(ctx); res.State != plugin.OK {
				e.Log.Error("could not remove settings of an unassigned profile; retrying later", "domain", d, "reason", res.Reason)
				continue
			}
			e.Log.Info("removed settings: no profile assigns this domain any more", "domain", d)
		}
		delete(e.managed, d)
		e.saveManaged()
	}
}

func (e *Engine) saveManaged() {
	if err := signing.WriteJSON(filepath.Join(e.Dir, fileManaged), e.managed, 0o600); err != nil {
		e.Log.Error("save managed domains", "err", err)
	}
}

func sameStatuses(a, b []protocol.DeclarationStatus) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func mergeReports(old, nw *protocol.StatusReport) *protocol.StatusReport {
	if old == nil {
		return nw
	}
	old.Full = old.Full || nw.Full
	if nw.Declarations != nil {
		old.Declarations = nw.Declarations
	}
	for k, v := range nw.Items {
		if old.Items == nil {
			old.Items = map[string]json.RawMessage{}
		}
		old.Items[k] = v
	}
	old.PolicyRuns = append(old.PolicyRuns, nw.PolicyRuns...)
	old.SelfService = append(old.SelfService, nw.SelfService...)
	return old
}

// Current returns the bundle being enforced, or nil.
func (e *Engine) Current() *protocol.Bundle {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.bundle
}

// Retire stops enforcement for good and asks every plugin that can to
// remove its managed configuration. It returns the plugins that failed.
func (e *Engine) Retire(ctx context.Context) []string {
	e.runMu.Lock()
	defer e.runMu.Unlock()
	e.stopped = true
	names := make([]string, 0, len(e.Plugins))
	for n := range e.Plugins {
		names = append(names, n)
	}
	sort.Strings(names)
	var failed []string
	for _, n := range names {
		r, ok := e.Plugins[n].(plugin.Remover)
		if !ok {
			continue
		}
		if res := r.Remove(ctx); res.State != plugin.OK {
			e.Log.Error("could not remove managed configuration", "domain", n, "reason", res.Reason)
			failed = append(failed, n+": "+res.Reason)
		} else {
			e.Log.Info("removed managed configuration", "domain", n)
		}
	}
	return failed
}
