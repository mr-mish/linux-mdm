// Package services implements the "system.services" domain: keep named
// systemd services stopped and disabled, or masked so nothing can start
// them. Services that aren't installed are skipped.
package services

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "system.services"

// Settings for system.services.
type Settings struct {
	// Disabled services are stopped and don't start at boot, but other
	// services or users with sudo can still start them.
	Disabled []string `json:"disabled,omitempty"`
	// Masked services can't be started at all.
	Masked []string `json:"masked,omitempty"`
}

// UnitPattern is a systemd unit name, as a catalog pattern.
const UnitPattern = `[a-zA-Z0-9@_.:\\-]+`

var unitRE = regexp.MustCompile(`^` + UnitPattern + `$`)

// protected are units the agent must never stop: they would cut the
// device off from the server or break logins.
var protected = []string{"mdm-agent", "ssh", "sshd", "dbus", "dbus-broker", "systemd-journald", "systemd-logind", "systemd-udevd", "systemd-networkd", "systemd-resolved", "NetworkManager", "networking", "getty@", "gdm", "gdm3", "polkit", "user@", "firewalld", "ufw"}

func normalize(u string) string {
	if !strings.Contains(u, ".") {
		return u + ".service"
	}
	return u
}

func isProtected(u string) bool {
	base := strings.TrimSuffix(u, ".service")
	base, _, _ = strings.Cut(base, "@")
	if strings.Contains(u, "@") {
		base += "@"
	}
	return slices.Contains(protected, base) || strings.HasPrefix(base, "systemd-journald")
}

type want struct {
	unit string
	mask bool
}

func parse(raw json.RawMessage) ([]want, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var out []want
	add := func(list []string, mask bool) error {
		for _, u := range list {
			if !unitRE.MatchString(u) {
				return fmt.Errorf("invalid unit name %q", u)
			}
			u = normalize(u)
			if isProtected(u) {
				return fmt.Errorf("%s can't be stopped by policy: the device would lose its connection or logins", u)
			}
			if seen[u] {
				return fmt.Errorf("%s is listed twice", u)
			}
			seen[u] = true
			out = append(out, want{u, mask})
		}
		return nil
	}
	if err := add(s.Masked, true); err != nil {
		return nil, err
	}
	if err := add(s.Disabled, false); err != nil {
		return nil, err
	}
	return out, nil
}

// Plugin implements system.services.
type Plugin struct{ Host sys.Host }

func New(h sys.Host) *Plugin     { return &Plugin{Host: h} }
func (p *Plugin) Domain() string { return Domain }

func (p *Plugin) query(ctx context.Context, verb, unit string) string {
	out, _ := p.Host.Run(ctx, nil, "systemctl", verb, unit)
	f := strings.Fields(out)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// exists reports whether systemd knows the unit file.
func (p *Plugin) exists(ctx context.Context, unit string) bool {
	out, _ := p.Host.Run(ctx, nil, "systemctl", "list-unit-files", "--no-legend", unit)
	return strings.TrimSpace(out) != ""
}

// problem returns why the unit isn't in the wanted state, or "".
func (p *Plugin) problem(ctx context.Context, w want) string {
	if !p.exists(ctx, w.unit) {
		return ""
	}
	enabled := p.query(ctx, "is-enabled", w.unit)
	if p.query(ctx, "is-active", w.unit) == "active" {
		return w.unit + " is running"
	}
	if w.mask {
		if enabled != "masked" && enabled != "masked-runtime" {
			return w.unit + " is not masked"
		}
		return ""
	}
	switch enabled {
	case "enabled", "enabled-runtime", "linked", "linked-runtime", "alias":
		return w.unit + " is enabled"
	}
	return ""
}

func (p *Plugin) supported() *plugin.Result {
	if !p.Host.Has("systemctl") || !sys.SystemdRunning(p.Host) {
		r := plugin.NotSupported("systemd is not running")
		return &r
	}
	return nil
}

func (p *Plugin) Check(ctx context.Context, raw json.RawMessage) plugin.Result {
	ws, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if r := p.supported(); r != nil {
		return *r
	}
	var probs []string
	for _, w := range ws {
		if pr := p.problem(ctx, w); pr != "" {
			probs = append(probs, pr)
		}
	}
	if len(probs) > 0 {
		return plugin.Drift("%s", strings.Join(probs, "; "))
	}
	return plugin.Ok()
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	ws, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if r := p.supported(); r != nil {
		return *r
	}
	var failed []string
	for _, w := range ws {
		if p.problem(ctx, w) == "" {
			continue
		}
		verb := "disable"
		if w.mask {
			verb = "mask"
		}
		if _, err := p.Host.Run(ctx, nil, "systemctl", verb, "--now", w.unit); err != nil {
			failed = append(failed, fmt.Sprintf("%s %s: %v", verb, w.unit, err))
		}
	}
	if len(failed) > 0 {
		return plugin.Fail("%s", strings.Join(failed, "; "))
	}
	return p.Check(ctx, raw)
}

func (p *Plugin) StatusItems(context.Context) map[string]any { return nil }

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }

var suggestions = []string{"bluetooth", "cups", "cups-browsed", "avahi-daemon", "ModemManager", "rpcbind", "nfs-server", "smbd", "vsftpd", "telnet.socket", "rsync", "snmpd", "postfix", "apache2", "httpd", "nginx", "xinetd", "openvpn", "wpa_supplicant"}

// Schema describes system.services for the console and server.
var Schema = catalog.Domain{
	Domain:    Domain,
	Title:     "Services",
	Category:  "System hardening",
	Summary:   "Keep services you don't want stopped: disabled at boot, or masked so nothing can start them.",
	Platforms: "All distributions with systemd. Services that aren't installed are skipped.",
	OnRetire:  "Services stay as they are.",
	Fields: []catalog.Field{
		{Key: "disabled", Type: catalog.List, Label: "Stop and disable", Help: "Stopped and not started at boot. A user with sudo can still start them.", Pattern: UnitPattern, PatternHelp: "a systemd unit name, such as cups or telnet.socket", Placeholder: "cups", Suggestions: suggestions},
		{Key: "masked", Type: catalog.List, Label: "Stop and mask", Help: "Can't be started at all, even by other services.", Pattern: UnitPattern, PatternHelp: "a systemd unit name, such as cups or telnet.socket", Placeholder: "avahi-daemon", Suggestions: suggestions},
	},
	Recommended: map[string]any{"disabled": []any{"cups-browsed"}, "masked": []any{"avahi-daemon", "rpcbind"}},
}
