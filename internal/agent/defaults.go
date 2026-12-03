package agent

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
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
		"agent.version":   i.AgentVersion,
	}
}

// NewDefault builds an agent with the real host plugins and engine.
// interval is how often the agent re-checks the host for drift (0 = 5m).
func NewDefault(id *Identity, stateDir string, interval time.Duration, log *slog.Logger) (*Agent, error) {
	a := &Agent{ID: id, Info: osinfo.Collect, Log: log, Dir: stateDir, Lock: LockSessions(sys.Real{}), Control: true,
		SelfServiceSocket: DefaultSelfServiceSocket, Updater: &Updater{Host: sys.Real{}, Current: version.Version}}
	eng, err := NewEngine(&Engine{
		Dir:      stateDir,
		DeviceID: id.DeviceID,
		Verifier: &signing.Verifier{RootPub: id.RootPublic, TenantID: id.TenantID},
		Plugins:  DefaultPlugins(sys.Real{}, a.Probe()),
		Facts:    Facts,
		Interval: interval,
		Log:      log,
		Host:     sys.Real{},

		BootID:      BootID,
		Sessions:    Sessions,
		NetState:    NetState,
		ConsoleUser: ConsoleUser,
		Network:     Network,
		Prompt:      DesktopPrompter{},
	})
	if err != nil {
		return nil, err
	}
	a.Engine = eng
	return a, nil
}
