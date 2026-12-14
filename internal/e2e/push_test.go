package e2e

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/agent"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

// valuePlugin is a fake domain whose host state is a single string.
type valuePlugin struct {
	mu      sync.Mutex
	value   string
	applies int
	removed bool
}

// Remove implements plugin.Remover.
func (p *valuePlugin) Remove(context.Context) plugin.Result {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.value, p.removed = "", true
	return plugin.Ok()
}

type valueSettings struct {
	Value string `json:"value"`
	// Extra fields so Postgres jsonb reorders keys.
	Zeta  int            `json:"zeta,omitempty"`
	Alpha map[string]any `json:"alpha_nested_settings,omitempty"`
}

func (p *valuePlugin) Domain() string { return "test.value" }

func (p *valuePlugin) Check(_ context.Context, raw json.RawMessage) plugin.Result {
	var s valueSettings
	if err := plugin.Decode(raw, &s); err != nil {
		return plugin.Fail("%v", err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.value != s.Value {
		return plugin.Drift("value is %q, want %q", p.value, s.Value)
	}
	return plugin.Ok()
}

func (p *valuePlugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	var s valueSettings
	plugin.Decode(raw, &s)
	p.mu.Lock()
	p.value = s.Value
	p.applies++
	p.mu.Unlock()
	return p.Check(ctx, raw)
}

func (p *valuePlugin) set(v string) { p.mu.Lock(); p.value = v; p.mu.Unlock() }

func (p *valuePlugin) get() (string, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.value, p.applies
}

func (p *valuePlugin) StatusItems(context.Context) map[string]any {
	p.mu.Lock()
	defer p.mu.Unlock()
	return map[string]any{"test.value": p.value}
}

type device struct {
	id     string
	plugin *valuePlugin
	engine *agent.Engine
	dir    string
	locks  *atomic.Int32
	runErr chan error
	// host is the fake host Lost mode acts on.
	host *sys.Fake
}

// lastUsers sets the login.last_user a test device reports, by hostname.
var lastUsers sync.Map

// startDevice enrolls through enrollNode and connects to connectNode.
func startDevice(t *testing.T, ctx context.Context, enrollNode, connectNode *env, host string) *device {
	t.Helper()
	dir := t.TempDir()
	enr, err := agent.Enroll(ctx, enrollNode.token(t), dir, info(host, "debian", "arm64")())
	if err != nil {
		t.Fatal(err)
	}
	return runDevice(t, ctx, dir, enr.DeviceID, connectNode, host)
}

// runDevice starts the agent of an enrolled device in dir, connected to
// connectNode.
func runDevice(t *testing.T, ctx context.Context, dir, deviceID string, connectNode *env, host string) *device {
	t.Helper()
	id, err := agent.LoadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	id.GatewayURL = strings.Replace(connectNode.url, "https://", "wss://", 1) + "/v1/ws"
	id.ServerURL = connectNode.url
	vp := &valuePlugin{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	verifier, err := id.Verifier(dir)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := agent.NewEngine(&agent.Engine{
		Dir:      dir,
		DeviceID: deviceID,
		Verifier: verifier,
		Plugins:  map[string]plugin.Plugin{vp.Domain(): vp},
		Facts: func() map[string]any {
			m := map[string]any{"os.id": "debian"}
			if u, ok := lastUsers.Load(host); ok {
				m["login.last_user"] = u
			}
			return m
		},
		Interval: time.Hour,
		Log:      log,
	})
	if err != nil {
		t.Fatal(err)
	}
	fake := sys.NewFake(t, "loginctl")
	if err := os.MkdirAll(fake.Path("/etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	d := &device{id: deviceID, plugin: vp, engine: eng, dir: dir, locks: &atomic.Int32{}, runErr: make(chan error, 1), host: fake}
	a := &agent.Agent{ID: id, Info: info(host, "debian", "arm64"), Log: log, Engine: eng, MaxBackoff: 200 * time.Millisecond,
		Dir: dir, Lock: func(context.Context) error { d.locks.Add(1); return nil },
		Lost: &agent.LostMode{Host: fake, Dir: dir, Log: log, Every: 50 * time.Millisecond}}
	stopped := make(chan struct{})
	go func() { d.runErr <- a.Run(ctx); close(stopped) }()
	// The agent writes into dir until it stops; wait for that before the
	// temporary directory is removed (cleanups run last-in first-out, after
	// the test's deferred cancel).
	t.Cleanup(func() {
		select {
		case <-stopped:
		case <-time.After(5 * time.Second):
		}
	})
	return d
}

func (e *env) putProfile(t *testing.T, name, enforcement, value string) int {
	t.Helper()
	body := server.ProfileRequest{Enforcement: enforcement, Declarations: []server.ConfigDeclaration{{
		Identifier: "com.linuxmdm.test.value", Domain: "test.value", Settings: json.RawMessage(`{"zeta":1,"value":"` + value + `","alpha_nested_settings":{"long_key_first":true,"b":[1,2]}}`),
	}}}
	return e.admin(t, "PUT", "/v1/admin/profiles/"+name, body, nil)
}

func (e *env) assign(t *testing.T, name string, targets ...string) int {
	t.Helper()
	return e.admin(t, "PUT", "/v1/admin/profiles/"+name+"/assignments", server.AssignRequest{Targets: targets}, nil)
}

// waitState polls the admin API until the declaration reaches state at version.
func (e *env) waitState(t *testing.T, deviceID, state string, version uint64) server.DeviceStatusView {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var v server.DeviceStatusView
	for time.Now().Before(deadline) {
		v = server.DeviceStatusView{}
		e.admin(t, "GET", "/v1/admin/devices/"+deviceID+"/status", nil, &v)
		if len(v.Declarations) == 1 && v.Declarations[0].State == state && v.Declarations[0].Version == version {
			return v
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("device %s never reached %s v%d: %+v", deviceID, state, version, v.Declarations)
	return v
}

func TestPushApplyDriftAndUpdate(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d := startDevice(t, ctx, e, e, "pi-1")

	if code := e.putProfile(t, "baseline", "remediate", "on"); code != http.StatusOK {
		t.Fatalf("put profile: %d", code)
	}
	if code := e.assign(t, "baseline", "all"); code != http.StatusOK {
		t.Fatalf("assign: %d", code)
	}
	v := e.waitState(t, d.id, protocol.StateApplied, 1)
	found := false
	for _, it := range v.Items {
		if it.Key == "test.value" && string(it.Value) == `"on"` {
			found = true
		}
	}
	if !found {
		t.Fatalf("inventory not reported: %+v", v.Items)
	}

	// Drift is remediated under "remediate".
	d.plugin.set("tampered")
	d.engine.Kick()
	deadline := time.Now().Add(5 * time.Second)
	for _, n := d.plugin.get(); n < 2 && time.Now().Before(deadline); _, n = d.plugin.get() {
		time.Sleep(20 * time.Millisecond)
	}
	e.waitState(t, d.id, protocol.StateApplied, 1)

	// New content gets version 2 and is pushed without the device asking.
	e.putProfile(t, "baseline", "remediate", "off")
	e.waitState(t, d.id, protocol.StateApplied, 2)

	// Under "report", drift is only reported.
	e.putProfile(t, "baseline", "report", "off")
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if b := d.engine.Current(); b != nil && len(b.Items) == 1 && b.Items[0].Enforcement == "report" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	d.plugin.set("tampered")
	d.engine.Kick()
	v = e.waitState(t, d.id, protocol.StateDrifted, 2)
	if !strings.Contains(v.Declarations[0].Reason, "tampered") {
		t.Fatalf("reason: %q", v.Declarations[0].Reason)
	}

	// Unassigning removes it from the device's view.
	e.assign(t, "baseline")
	e.admin(t, "GET", "/v1/admin/devices/"+d.id+"/status", nil, &v)
	if len(v.Declarations) != 0 {
		t.Fatalf("declarations after unassign: %+v", v.Declarations)
	}
}

func TestConflictingProfilesRejected(t *testing.T) {
	e := newEnv(t)
	e.putProfile(t, "a", "remediate", "x")
	e.assign(t, "a", "all")
	body := server.ProfileRequest{Declarations: []server.ConfigDeclaration{{Identifier: "com.linuxmdm.test.other", Domain: "test.value", Settings: json.RawMessage(`{"value":"y"}`)}}}
	if code := e.admin(t, "PUT", "/v1/admin/profiles/b", body, nil); code != http.StatusOK {
		t.Fatalf("unassigned profile should be accepted: %d", code)
	}
	var pe protocol.Error
	if code := e.admin(t, "PUT", "/v1/admin/profiles/b/assignments", server.AssignRequest{Targets: []string{"all"}}, &pe); code != http.StatusConflict {
		t.Fatalf("conflicting assignment: %d", code)
	}
	if !strings.Contains(pe.Message, "test.value") {
		t.Fatalf("message: %q", pe.Message)
	}
}

func TestOfflineEnforcementFromStoredBundle(t *testing.T) {
	e := newEnv(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	d := startDevice(t, ctx, e, e, "laptop-1")
	e.putProfile(t, "baseline", "remediate", "on")
	e.assign(t, "baseline", "all")
	e.waitState(t, d.id, protocol.StateApplied, 1)
	cancel()

	// A restarted agent with no server enforces the stored signed bundle.
	id, _ := agent.LoadIdentity(d.dir)
	vp := &valuePlugin{value: "tampered"}
	eng, err := agent.NewEngine(&agent.Engine{
		Dir: d.dir, DeviceID: d.id,
		Verifier: &signing.Verifier{RootPub: id.RootPublic, TenantID: id.TenantID},
		Plugins:  map[string]plugin.Plugin{vp.Domain(): vp},
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatal(err)
	}
	eng.Reconcile(context.Background())
	if v, _ := vp.get(); v != "on" {
		t.Fatalf("offline remediation did not happen: %q", v)
	}
}

// Two gateway nodes share Postgres; a change made through node A reaches a
// device connected to node B via LISTEN/NOTIFY.
func TestTwoNodesFanOut(t *testing.T) {
	sh := newShared(t)
	if sh.pg == nil {
		t.Skip("MDM_TEST_DATABASE_URL not set")
	}
	a := sh.node(t, &server.PGNotifier{Pool: sh.pg.Pool})
	b := sh.node(t, &server.PGNotifier{Pool: sh.pg.Pool})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d := startDevice(t, ctx, a, b, "pi-2")
	// Wait until the device is connected to node B.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		var dv server.DeviceView
		b.admin(t, "GET", "/v1/admin/devices/"+d.id, nil, &dv)
		if dv.Online {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	a.putProfile(t, "baseline", "remediate", "on")
	a.assign(t, "baseline", "all")
	a.waitState(t, d.id, protocol.StateApplied, 1)
}
