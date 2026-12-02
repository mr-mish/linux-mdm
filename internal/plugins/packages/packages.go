// Package packages implements the "packages.required" domain: make sure a
// list of packages is installed, using apt on Debian-family systems and
// dnf on Fedora-family systems.
package packages

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/osinfo"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "packages.required"

// Settings for packages.required.
type Settings struct {
	// Required packages on every distro.
	Required []string `json:"required"`
	// ByFamily adds packages per distro family ("debian", "fedora"), for
	// packages whose names differ.
	ByFamily map[string][]string `json:"by_family,omitempty"`
}

var pkgName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.+_-]*$`)

// Manager installs and queries packages.
type Manager struct {
	Host   sys.Host
	Family string // "debian" or "fedora"
}

// NewManager detects the package manager for host.
func NewManager(h sys.Host) *Manager {
	return &Manager{Host: h, Family: osinfo.Family(osinfo.ReadOSReleaseAt(h.Path("/etc/os-release")))}
}

// Supported reports whether the host has a package manager we drive.
func (m *Manager) Supported() error {
	switch m.Family {
	case "debian":
		if !m.Host.Has("dpkg-query") || !m.Host.Has("apt-get") {
			return fmt.Errorf("apt not found")
		}
	case "fedora":
		if !m.Host.Has("rpm") || !m.Host.Has("dnf") {
			return fmt.Errorf("dnf not found")
		}
	default:
		return fmt.Errorf("unsupported distribution family")
	}
	return nil
}

// Installed reports whether a package is installed.
func (m *Manager) Installed(ctx context.Context, name string) bool {
	switch m.Family {
	case "debian":
		out, err := m.Host.Run(ctx, nil, "dpkg-query", "-W", "-f=${Status}", name)
		return err == nil && strings.Contains(out, "install ok installed")
	case "fedora":
		_, err := m.Host.Run(ctx, nil, "rpm", "-q", name)
		return err == nil
	}
	return false
}

// Install installs packages non-interactively.
func (m *Manager) Install(ctx context.Context, names ...string) error {
	if len(names) == 0 {
		return nil
	}
	switch m.Family {
	case "debian":
		env := []string{"DEBIAN_FRONTEND=noninteractive"}
		args := append([]string{"install", "-y", "-q", "--no-install-recommends"}, names...)
		if _, err := m.Host.Run(ctx, env, "apt-get", args...); err != nil {
			// Package lists may be stale or missing (fresh images); refresh once.
			if _, uerr := m.Host.Run(ctx, env, "apt-get", "update", "-q"); uerr != nil {
				return fmt.Errorf("apt-get update: %w", uerr)
			}
			if _, err := m.Host.Run(ctx, env, "apt-get", args...); err != nil {
				return err
			}
		}
		return nil
	case "fedora":
		_, err := m.Host.Run(ctx, nil, "dnf", append([]string{"install", "-y", "-q"}, names...)...)
		return err
	}
	return fmt.Errorf("unsupported distribution family")
}

// Plugin implements packages.required.
type Plugin struct{ M *Manager }

// New returns the plugin for host.
func New(h sys.Host) *Plugin { return &Plugin{M: NewManager(h)} }

func (p *Plugin) Domain() string { return Domain }

func (p *Plugin) wanted(raw json.RawMessage) ([]string, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	all := append(slices.Clone(s.Required), s.ByFamily[p.M.Family]...)
	for _, n := range all {
		if !pkgName.MatchString(n) {
			return nil, fmt.Errorf("invalid package name %q", n)
		}
	}
	slices.Sort(all)
	return slices.Compact(all), nil
}

func (p *Plugin) missing(ctx context.Context, want []string) []string {
	var miss []string
	for _, n := range want {
		if !p.M.Installed(ctx, n) {
			miss = append(miss, n)
		}
	}
	return miss
}

func (p *Plugin) Check(ctx context.Context, raw json.RawMessage) plugin.Result {
	want, err := p.wanted(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if err := p.M.Supported(); err != nil {
		return plugin.NotSupported("%v", err)
	}
	if miss := p.missing(ctx, want); len(miss) > 0 {
		return plugin.Drift("missing packages: %s", strings.Join(miss, ", "))
	}
	return plugin.Ok()
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	want, err := p.wanted(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if err := p.M.Supported(); err != nil {
		return plugin.NotSupported("%v", err)
	}
	miss := p.missing(ctx, want)
	if err := p.M.Install(ctx, miss...); err != nil {
		return plugin.Fail("install %s: %v", strings.Join(miss, ", "), err)
	}
	return p.Check(ctx, raw)
}

func (p *Plugin) StatusItems(context.Context) map[string]any {
	return map[string]any{"os.family": p.M.Family}
}

// Remove uninstalls packages non-interactively.
func (m *Manager) Remove(ctx context.Context, names ...string) error {
	if len(names) == 0 {
		return nil
	}
	switch m.Family {
	case "debian":
		_, err := m.Host.Run(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, "apt-get", append([]string{"remove", "-y", "-q"}, names...)...)
		return err
	case "fedora":
		_, err := m.Host.Run(ctx, nil, "dnf", append([]string{"remove", "-y", "-q"}, names...)...)
		return err
	}
	return fmt.Errorf("unsupported distribution family")
}
