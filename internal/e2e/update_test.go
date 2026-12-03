package e2e

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/agent"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/store"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

// updEnv is a server with agent packages and one enrolled Debian arm64
// device whose agent "installs" packages through a fake systemd-run.
type updEnv struct {
	*env
	downloads string
	dir       string
	id        string

	mu        sync.Mutex
	installed []string // package contents handed to systemd-run
	// onInstall decides what the fake install does: restart into the new
	// version (true) or fail (false).
	onInstall func(content string) bool
	restart   chan string // version to restart the agent with
}

func writePkg(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func newUpdEnv(t *testing.T, autoOff bool) *updEnv {
	t.Helper()
	sh := newShared(t)
	sh.downloads = t.TempDir()
	writePkg(t, sh.downloads, "mdm-agent_0.9.0_arm64.deb", "old arm64 deb")
	writePkg(t, sh.downloads, "mdm-agent_0.10.0_arm64.deb", "new arm64 deb")
	writePkg(t, sh.downloads, "mdm-agent_0.10.0_amd64.deb", "new amd64 deb")
	writePkg(t, sh.downloads, "mdm-agent-0.10.0-1.aarch64.rpm", "new aarch64 rpm")
	u := &updEnv{env: sh.node(t, nil), downloads: sh.downloads, restart: make(chan string, 4)}
	if autoOff {
		u.setAuto(t, false)
	}
	return u
}

func (u *updEnv) setAuto(t *testing.T, on bool) {
	t.Helper()
	if code := u.admin(t, "PUT", "/v1/admin/settings/agent-updates", server.AgentUpdateSettings{AutoUpdate: on}, nil); code != http.StatusOK {
		t.Fatalf("settings: %d", code)
	}
}

// run enrolls (first call) and runs an agent reporting ver until ctx ends.
func (u *updEnv) run(t *testing.T, ctx context.Context, ver string) {
	t.Helper()
	if u.dir == "" {
		u.dir = t.TempDir()
		enr, err := agent.Enroll(ctx, u.token(t), u.dir, info("pi-1", "debian", "arm64")())
		if err != nil {
			t.Fatal(err)
		}
		u.id = enr.DeviceID
	}
	id, err := agent.LoadIdentity(u.dir)
	if err != nil {
		t.Fatal(err)
	}
	h := sys.NewFake(t, "dpkg", "apt-get", "systemd-run", "systemctl")
	h.On("dpkg --print-architecture", func([]string) (string, error) { return "arm64\n", nil })
	h.On("systemctl is-active", func([]string) (string, error) { return "inactive\n", sys.Fail(3, "inactive") })
	h.On("systemd-run", func(args []string) (string, error) {
		script := args[len(args)-1]
		var path string
		for _, f := range strings.Split(script, "'") {
			if strings.HasSuffix(f, ".deb") {
				path = f
			}
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return "", err
		}
		u.mu.Lock()
		u.installed = append(u.installed, string(b))
		ok := u.onInstall == nil || u.onInstall(string(b))
		u.mu.Unlock()
		if ok {
			u.restart <- string(b)
		} else {
			_ = os.WriteFile(filepath.Join(u.dir, "update", "install.log"), []byte("E: dpkg was interrupted"), 0o600)
		}
		return "", nil
	})
	inf := func() protocol.DeviceInfo {
		i := info("pi-1", "debian", "arm64")()
		i.AgentVersion = ver
		return i
	}
	a := &agent.Agent{ID: id, Info: inf, Dir: u.dir, MaxBackoff: 200 * time.Millisecond,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
		Updater: &agent.Updater{Host: h, Current: ver, Grace: 100 * time.Millisecond, Poll: 50 * time.Millisecond}}
	go a.Run(ctx)
}

func (u *updEnv) commands(t *testing.T) []store.Command {
	t.Helper()
	var cs []store.Command
	u.admin(t, "GET", "/v1/admin/devices/"+u.id+"/commands", nil, &cs)
	return cs
}

func (u *updEnv) waitUpdate(t *testing.T) store.Command {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, c := range u.commands(t) {
			if c.Action == store.ActionUpdateAgent && !c.Open() {
				return c
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("no finished update command")
	return store.Command{}
}

func TestAgentAutoUpdate(t *testing.T) {
	u := newUpdEnv(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var v server.VersionsView
	u.admin(t, "GET", "/v1/admin/versions", nil, &v)
	if v.Agent.Version != "0.10.0" || len(v.Agent.Packages) != 3 || !v.AutoUpdate {
		t.Fatalf("versions: %+v", v)
	}

	old, stopOld := context.WithCancel(ctx)
	u.run(t, old, "0.9.0")
	// The server queues an update on connect; the agent downloads the
	// arm64 .deb, checks its hash and hands it to systemd-run.
	select {
	case <-u.restart:
	case <-ctx.Done():
		t.Fatal("update never installed")
	}
	u.mu.Lock()
	got := append([]string(nil), u.installed...)
	u.mu.Unlock()
	if len(got) != 1 || got[0] != "new arm64 deb" {
		t.Fatalf("installed %q", got)
	}
	// The package restarts the agent on the new version.
	stopOld()
	u.waitOnline(t, u.id, false)
	u.run(t, ctx, "0.10.0")
	c := u.waitUpdate(t)
	if c.State != store.CmdSucceeded || c.Version != "0.10.0" {
		t.Fatalf("update command: %+v", c)
	}
	var dv server.DeviceView
	u.admin(t, "GET", "/v1/admin/devices/"+u.id, nil, &dv)
	if dv.AgentVersion != "0.10.0" || dv.AgentOutdated {
		t.Fatalf("device after update: %+v", dv)
	}
	if _, err := os.Stat(filepath.Join(u.dir, "update.json")); !os.IsNotExist(err) {
		t.Fatalf("update.json left behind: %v", err)
	}
	// Up to date now: a manual update is refused.
	if code := u.admin(t, "POST", "/v1/admin/devices/"+u.id+"/actions", server.ActionRequest{Action: store.ActionUpdateAgent}, nil); code != http.StatusConflict {
		t.Fatalf("manual update of an up-to-date agent: %d", code)
	}
}

func TestAgentUpdateFailsAndIsNotRetried(t *testing.T) {
	u := newUpdEnv(t, false)
	u.onInstall = func(string) bool { return false }
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	u.run(t, ctx, "0.9.0")
	c := u.waitUpdate(t)
	if c.State != store.CmdFailed || !strings.Contains(c.Detail, "dpkg was interrupted") {
		t.Fatalf("failed update: %+v", c)
	}
	// Reconnecting doesn't queue the same failing update again.
	// (Turning auto update on again re-checks every device.)
	u.setAuto(t, true)
	time.Sleep(300 * time.Millisecond)
	n := 0
	for _, c := range u.commands(t) {
		if c.Action == store.ActionUpdateAgent {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d update commands after reconnect", n)
	}
	// The admin can retry by hand.
	u.mu.Lock()
	u.onInstall = nil
	u.mu.Unlock()
	if code := u.admin(t, "POST", "/v1/admin/devices/"+u.id+"/actions", server.ActionRequest{Action: store.ActionUpdateAgent}, nil); code != http.StatusAccepted {
		t.Fatalf("manual retry: %d", code)
	}
	select {
	case <-u.restart:
	case <-ctx.Done():
		t.Fatal("retry never installed")
	}
}

func TestAgentUpdateRejectsTamperedPackage(t *testing.T) {
	u := newUpdEnv(t, true)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// Hash the packages, then swap the content without changing size or
	// time, so the server still signs the original hash.
	var v server.VersionsView
	u.admin(t, "GET", "/v1/admin/versions", nil, &v)
	p := filepath.Join(u.downloads, "mdm-agent_0.10.0_arm64.deb")
	st, _ := os.Stat(p)
	writePkg(t, u.downloads, "mdm-agent_0.10.0_arm64.deb", "bad arm64 deb")
	_ = os.Chtimes(p, st.ModTime(), st.ModTime())

	u.run(t, ctx, "0.9.0")
	u.waitOnline(t, u.id, true)
	if cs := u.commands(t); len(cs) != 0 {
		t.Fatalf("auto update off, but commands queued: %+v", cs)
	}
	var res map[string]any
	if code := u.admin(t, "POST", "/v1/admin/agent-updates", nil, &res); code != http.StatusAccepted || res["queued"] != float64(1) {
		t.Fatalf("update all: %d %v", code, res)
	}
	c := u.waitUpdate(t)
	if c.State != store.CmdFailed || !strings.Contains(c.Detail, "SHA-256") {
		t.Fatalf("tampered update: %+v", c)
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.installed) != 0 {
		t.Fatalf("installed a tampered package: %q", u.installed)
	}
}

func TestOldAgentIsLeftForInstallScript(t *testing.T) {
	u := newUpdEnv(t, false)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// 0.7.0 agents don't know update_agent; they get no command.
	u.run(t, ctx, "0.7.0")
	u.waitOnline(t, u.id, true)
	time.Sleep(200 * time.Millisecond)
	if cs := u.commands(t); len(cs) != 0 {
		t.Fatalf("commands for a 0.7.0 agent: %+v", cs)
	}
	var dv server.DeviceView
	u.admin(t, "GET", "/v1/admin/devices/"+u.id, nil, &dv)
	if !dv.AgentOutdated || !dv.AgentManualUpdate {
		t.Fatalf("device view: %+v", dv)
	}
	var v server.VersionsView
	u.admin(t, "GET", "/v1/admin/versions", nil, &v)
	if v.Outdated != 1 || v.Manual != 1 {
		t.Fatalf("versions: %+v", v)
	}
	if code := u.admin(t, "POST", "/v1/admin/devices/"+u.id+"/actions", server.ActionRequest{Action: store.ActionUpdateAgent}, nil); code != http.StatusConflict {
		t.Fatalf("manual update of a 0.7.0 agent: %d", code)
	}
}
