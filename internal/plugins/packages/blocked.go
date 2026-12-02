package packages

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

// BlockedDomain removes packages that must not be installed.
const BlockedDomain = "packages.blocked"

// BlockedSettings for packages.blocked.
type BlockedSettings struct {
	Blocked  []string            `json:"blocked"`
	ByFamily map[string][]string `json:"by_family,omitempty"`
}

// essential packages can't be blocked: removing them would break the
// device or cut it off from management.
var essential = []string{"mdm-agent", "apt", "dpkg", "dnf", "dnf5", "rpm", "systemd", "sudo", "openssh-server", "openssh-client", "bash", "coreutils", "libc6", "glibc", "linux-image-generic", "kernel", "kernel-core", "base-files", "fedora-release", "passwd", "login", "util-linux", "ca-certificates", "curl"}

func (p *Blocked) wanted(raw json.RawMessage) ([]string, error) {
	var s BlockedSettings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	all := slices.Clone(s.Blocked)
	for fam, names := range s.ByFamily {
		if fam != "debian" && fam != "fedora" {
			return nil, fmt.Errorf("by_family: unknown family %q (use debian or fedora)", fam)
		}
		if p == nil || fam == p.M.Family {
			all = append(all, names...)
		} else {
			for _, n := range names {
				if !pkgName.MatchString(n) {
					return nil, fmt.Errorf("invalid package name %q", n)
				}
			}
		}
	}
	for _, n := range all {
		if !pkgName.MatchString(n) {
			return nil, fmt.Errorf("invalid package name %q", n)
		}
		if slices.Contains(essential, n) || strings.HasPrefix(n, "linux-image") {
			return nil, fmt.Errorf("%s can't be blocked: the device needs it", n)
		}
	}
	slices.Sort(all)
	return slices.Compact(all), nil
}

// Blocked implements packages.blocked.
type Blocked struct{ M *Manager }

// NewBlocked returns the plugin for host.
func NewBlocked(h sys.Host) *Blocked { return &Blocked{M: NewManager(h)} }

func (p *Blocked) Domain() string { return BlockedDomain }

func (p *Blocked) present(ctx context.Context, names []string) []string {
	var out []string
	for _, n := range names {
		if p.M.Installed(ctx, n) {
			out = append(out, n)
		}
	}
	return out
}

func (p *Blocked) Check(ctx context.Context, raw json.RawMessage) plugin.Result {
	names, err := p.wanted(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if err := p.M.Supported(); err != nil {
		return plugin.NotSupported("%v", err)
	}
	if got := p.present(ctx, names); len(got) > 0 {
		return plugin.Drift("blocked packages installed: %s", strings.Join(got, ", "))
	}
	return plugin.Ok()
}

func (p *Blocked) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	names, err := p.wanted(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if err := p.M.Supported(); err != nil {
		return plugin.NotSupported("%v", err)
	}
	got := p.present(ctx, names)
	if err := p.M.Remove(ctx, got...); err != nil {
		return plugin.Fail("remove %s: %v", strings.Join(got, ", "), err)
	}
	return p.Check(ctx, raw)
}

func (p *Blocked) StatusItems(context.Context) map[string]any { return nil }

// ValidateBlocked checks settings without a host.
func ValidateBlocked(raw json.RawMessage) error { _, err := (*Blocked)(nil).wanted(raw); return err }

// BlockedSchema describes packages.blocked for the console and server.
var BlockedSchema = catalog.Domain{
	Domain:    BlockedDomain,
	Title:     "Blocked software",
	Category:  "Software",
	Summary:   "Uninstall packages that must not be on devices, and remove them again if someone reinstalls them.",
	Platforms: "apt on Ubuntu, Debian and Raspberry Pi OS; dnf on Fedora.",
	OnRetire:  "Nothing is reinstalled.",
	Fields: []catalog.Field{
		{Key: "blocked", Type: catalog.List, Label: "Packages to remove", Pattern: PackagePattern, PatternHelp: "a package name", Placeholder: "telnet", Suggestions: []string{"telnet", "rsh-client", "rsh-server", "telnetd", "nis", "talk", "tftp", "xinetd", "john", "hydra", "nmap", "wireshark", "transmission-gtk", "qbittorrent"}},
		{Key: "by_family", Type: catalog.Object, Label: "Packages per distro family", Help: "For packages whose names differ between distros.", Fields: []catalog.Field{
			{Key: "debian", Type: catalog.List, Label: "Ubuntu, Debian, Raspberry Pi OS", Pattern: PackagePattern, PatternHelp: "a package name", Suggestions: []string{"telnetd", "rsh-server"}},
			{Key: "fedora", Type: catalog.List, Label: "Fedora", Pattern: PackagePattern, PatternHelp: "a package name", Suggestions: []string{"telnet-server", "rsh-server"}},
		}},
	},
	Recommended: map[string]any{"blocked": []any{"telnet", "rsh-client", "tftp"}},
}
