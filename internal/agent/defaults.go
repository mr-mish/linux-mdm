package agent

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mr-mish/linux-mdm/internal/osinfo"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/plugins/registry"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/sys"
	"github.com/mr-mish/linux-mdm/internal/version"
)

// Probe returns a function that checks the server is reachable over the
// device's mTLS identity. Plugins that touch networking use it to roll
// back changes that cut the device off.
func (a *Agent) Probe() func(context.Context) error {
	return func(ctx context.Context) error {
		tlsCfg, err := a.tlsConfig()
		if err != nil {
			return err
		}
		c := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment}}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(a.ID.ServerURL, "/")+"/healthz", nil)
		resp, err := c.Do(req)
		if err != nil {
			return err
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("healthz returned %s", resp.Status)
		}
		return nil
	}
}

// DefaultPlugins returns every payload plugin for the real host.
func DefaultPlugins(h sys.Host, probe func(context.Context) error) map[string]plugin.Plugin {
	return registry.Plugins(h, probe)
}

// Facts reports base inventory items.
func Facts() map[string]any {
	i := osinfo.Collect()
	return map[string]any{
		"os.id":           i.OSID,
		"os.version":      i.OSVersion,
		"os.pretty_name":  i.OSPretty,
		"os.kernel":       i.Kernel,
		"os.arch":         i.Arch,
		"device.hostname": i.Hostname,
		"device.serial":   i.Serial,
		"agent.version":   i.AgentVersion,
	}
}

// LoginFacts adds who is logged in: login.users (user names of the
// logged-in sessions, sorted, joined by ", ") and login.last_user (the
// console user now, or the last one seen, kept in dir across restarts).
func LoginFacts(dir string, base func() map[string]any, sessions func() map[string]string, console func() string) func() map[string]any {
	var mu sync.Mutex
	path := filepath.Join(dir, "last-user")
	return func() map[string]any {
		m := base()
		if m == nil {
			m = map[string]any{}
		}
		seen := map[string]bool{}
		var users []string
		for _, u := range sessions() {
			if !seen[u] {
				seen[u] = true
				users = append(users, u)
			}
		}
		sort.Strings(users)
		m["login.users"] = strings.Join(users, ", ")
		mu.Lock()
		defer mu.Unlock()
		last := console()
		if last != "" {
			if b, _ := os.ReadFile(path); strings.TrimSpace(string(b)) != last {
				_ = os.WriteFile(path, []byte(last+"\n"), 0o600)
			}
		} else if b, err := os.ReadFile(path); err == nil {
			last = strings.TrimSpace(string(b))
		}
		m["login.last_user"] = last
		return m
	}
}

// NewDefault builds an agent with the real host plugins and engine.
// interval is how often the agent re-checks the host for drift (0 = 5m).
func NewDefault(id *Identity, stateDir string, interval time.Duration, log *slog.Logger) (*Agent, error) {
	a := &Agent{ID: id, Info: osinfo.Collect, Log: log, Dir: stateDir, Lock: LockSessions(sys.Real{}), Control: true,
		Updater: &Updater{Host: sys.Real{}, Current: version.Version},
		Lost:    &LostMode{Host: sys.Real{}, Dir: stateDir, Log: log}}
	eng, err := NewEngine(&Engine{
		Dir:      stateDir,
		DeviceID: id.DeviceID,
		Verifier: &signing.Verifier{RootPub: id.RootPublic, TenantID: id.TenantID},
		Plugins:  DefaultPlugins(sys.Real{}, a.Probe()),
		Facts:    LoginFacts(stateDir, Facts, Sessions, ConsoleUser),
		Interval: interval,
		Log:      log,
		Host:     sys.Real{},

		BootID:      BootID,
		Sessions:    Sessions,
		NetState:    NetState,
		ConsoleUser: ConsoleUser,
		Network:     Network,
	})
	if err != nil {
		return nil, err
	}
	a.Engine = eng
	return a, nil
}
