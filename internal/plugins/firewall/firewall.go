// Package firewall implements the "security.firewall" domain. One
// distro-neutral policy is applied through the distro's own front end:
// ufw on Debian-family systems, firewalld on Fedora-family systems. The
// agent never manages its own nftables table, so it coexists with Docker
// and rules developers already rely on. Rules it didn't add are left alone.
package firewall

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/plugins/packages"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "security.firewall"

// Settings for security.firewall.
type Settings struct {
	// Enabled turns the firewall on. Setting false only reports; the
	// agent never turns a firewall off.
	Enabled bool `json:"enabled"`
	// DefaultIncoming is "deny" (default) or "allow". ufw only.
	DefaultIncoming string `json:"default_incoming,omitempty"`
	// Allow lists inbound ports as "22/tcp" or "60000:61000/udp".
	Allow []string `json:"allow,omitempty"`
	// KeepSSH adds 22/tcp to Allow so a remote device can't be locked
	// out. Defaults to true.
	KeepSSH *bool `json:"keep_ssh,omitempty"`
}

var portRE = regexp.MustCompile(`^([0-9]{1,5})(:([0-9]{1,5}))?/(tcp|udp)$`)

func parse(raw json.RawMessage) (*Settings, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	if s.DefaultIncoming == "" {
		s.DefaultIncoming = "deny"
	}
	if s.DefaultIncoming != "deny" && s.DefaultIncoming != "allow" {
		return nil, fmt.Errorf("default_incoming must be deny or allow")
	}
	if s.KeepSSH == nil || *s.KeepSSH {
		s.Allow = append(s.Allow, "22/tcp")
	}
	for _, p := range s.Allow {
		if !portRE.MatchString(p) {
			return nil, fmt.Errorf("invalid port %q, want e.g. 22/tcp or 60000:61000/udp", p)
		}
	}
	slices.Sort(s.Allow)
	s.Allow = slices.Compact(s.Allow)
	return &s, nil
}

// backend is ufw or firewalld.
type backend interface {
	name() string
	// state returns whether the firewall is active, the default incoming
	// policy ("" if unknown) and the allowed ports.
	state(ctx context.Context) (active bool, defIn string, allowed []string, err error)
	enable(ctx context.Context, defIn string) error
	disable(ctx context.Context) error
	allow(ctx context.Context, port string) error
	removeAllow(ctx context.Context, port string) error
	supportsDefault(defIn string) bool
}

// Plugin implements security.firewall.
type Plugin struct {
	Host sys.Host
	Pkg  *packages.Manager
	// Probe checks that the device can still reach the server. If it
	// fails after a change, the change is rolled back. Nil skips the check.
	Probe func(ctx context.Context) error
	// ProbeDelay is how long to wait before probing.
	ProbeDelay time.Duration
}

// New returns the plugin for host.
func New(h sys.Host, probe func(context.Context) error) *Plugin {
	return &Plugin{Host: h, Pkg: packages.NewManager(h), Probe: probe, ProbeDelay: 2 * time.Second}
}

func (p *Plugin) Domain() string { return Domain }

func (p *Plugin) backend() backend {
	switch {
	case p.Host.Has("ufw"):
		return &ufw{h: p.Host}
	case p.Host.Has("firewall-cmd"):
		return &firewalld{h: p.Host}
	}
	return nil
}

func diff(ctx context.Context, b backend, s *Settings) (plugin.Result, []string) {
	active, defIn, allowed, err := b.state(ctx)
	if err != nil {
		return plugin.Fail("%s: %v", b.name(), err), nil
	}
	if !b.supportsDefault(s.DefaultIncoming) {
		return plugin.Fail("%s does not support default_incoming=%s", b.name(), s.DefaultIncoming), nil
	}
	var missing []string
	for _, port := range s.Allow {
		if !slices.Contains(allowed, port) {
			missing = append(missing, port)
		}
	}
	switch {
	case s.Enabled && !active:
		return plugin.Drift("%s is not active", b.name()), missing
	case s.Enabled && defIn != "" && defIn != s.DefaultIncoming:
		return plugin.Drift("default incoming policy is %s, want %s", defIn, s.DefaultIncoming), missing
	case s.Enabled && len(missing) > 0:
		return plugin.Drift("ports not allowed: %s", strings.Join(missing, ", ")), missing
	}
	return plugin.Ok(), nil
}

func (p *Plugin) Check(ctx context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	b := p.backend()
	if b == nil {
		if !s.Enabled {
			return plugin.Ok()
		}
		return plugin.Drift("no firewall installed (ufw or firewalld)")
	}
	r, _ := diff(ctx, b, s)
	return r
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if !s.Enabled {
		return p.Check(ctx, raw)
	}
	b := p.backend()
	if b == nil {
		// Debian and Raspberry Pi OS ship without a firewall front end.
		if p.Pkg.Family != "debian" {
			return plugin.Fail("no firewall installed; install firewalld")
		}
		if err := p.Pkg.Install(ctx, "ufw"); err != nil {
			return plugin.Fail("install ufw: %v", err)
		}
		if b = p.backend(); b == nil {
			return plugin.Fail("ufw not found after install")
		}
	}
	wasActive, _, _, err := b.state(ctx)
	if err != nil {
		return plugin.Fail("%s: %v", b.name(), err)
	}
	r, missing := diff(ctx, b, s)
	if r.State == plugin.OK || r.State == plugin.Failed {
		return r
	}
	var added []string
	rollback := func(cause string) plugin.Result {
		for _, port := range added {
			_ = b.removeAllow(ctx, port)
		}
		if !wasActive {
			_ = b.disable(ctx)
		}
		return plugin.Fail("rolled back: %s", cause)
	}
	// Open ports before enabling so SSH stays reachable.
	for _, port := range missing {
		if err := b.allow(ctx, port); err != nil {
			return rollback(fmt.Sprintf("allow %s: %v", port, err))
		}
		added = append(added, port)
	}
	if err := b.enable(ctx, s.DefaultIncoming); err != nil {
		return rollback(fmt.Sprintf("enable %s: %v", b.name(), err))
	}
	if p.Probe != nil {
		select {
		case <-ctx.Done():
		case <-time.After(p.ProbeDelay):
		}
		if err := p.Probe(ctx); err != nil {
			return rollback(fmt.Sprintf("server unreachable after change: %v", err))
		}
	}
	r, _ = diff(ctx, b, s)
	return r
}

func (p *Plugin) StatusItems(ctx context.Context) map[string]any {
	b := p.backend()
	if b == nil {
		return map[string]any{"firewall.backend": "none", "firewall.active": false}
	}
	active, _, _, err := b.state(ctx)
	if err != nil {
		return map[string]any{"firewall.backend": b.name()}
	}
	return map[string]any{"firewall.backend": b.name(), "firewall.active": active}
}

// --- ufw ---

type ufw struct{ h sys.Host }

func (*ufw) name() string                { return "ufw" }
func (*ufw) supportsDefault(string) bool { return true }

var ufwDefaultRE = regexp.MustCompile(`(?m)^Default:\s*(\w+) \(incoming\)`)

func (u *ufw) state(ctx context.Context) (bool, string, []string, error) {
	out, err := u.h.Run(ctx, nil, "ufw", "status", "verbose")
	if err != nil {
		return false, "", nil, err
	}
	active := strings.Contains(out, "Status: active")
	var defIn string
	if m := ufwDefaultRE.FindStringSubmatch(out); m != nil {
		switch m[1] {
		case "deny", "reject":
			defIn = "deny"
		case "allow":
			defIn = "allow"
		}
	}
	var allowed []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		// "22/tcp   ALLOW IN   Anywhere"; skip v6 duplicates and rules limited to one source.
		if len(f) >= 4 && f[1] == "ALLOW" && f[2] == "IN" && f[3] == "Anywhere" && portRE.MatchString(f[0]) {
			allowed = append(allowed, f[0])
		}
	}
	return active, defIn, allowed, nil
}

func (u *ufw) enable(ctx context.Context, defIn string) error {
	if _, err := u.h.Run(ctx, nil, "ufw", "default", defIn, "incoming"); err != nil {
		return err
	}
	_, err := u.h.Run(ctx, nil, "ufw", "--force", "enable")
	return err
}

func (u *ufw) disable(ctx context.Context) error {
	_, err := u.h.Run(ctx, nil, "ufw", "disable")
	return err
}

func (u *ufw) allow(ctx context.Context, port string) error {
	_, err := u.h.Run(ctx, nil, "ufw", "allow", port)
	return err
}

func (u *ufw) removeAllow(ctx context.Context, port string) error {
	_, err := u.h.Run(ctx, nil, "ufw", "delete", "allow", port)
	return err
}

// --- firewalld ---

type firewalld struct{ h sys.Host }

func (*firewalld) name() string { return "firewalld" }

// firewalld zones reject unsolicited traffic by default; opening
// everything would mean changing the zone target, which we don't do.
func (*firewalld) supportsDefault(d string) bool { return d == "deny" }

func toFirewalld(port string) string   { return strings.Replace(port, ":", "-", 1) }
func fromFirewalld(port string) string { return strings.Replace(port, "-", ":", 1) }

func (f *firewalld) state(ctx context.Context) (bool, string, []string, error) {
	out, err := f.h.Run(ctx, nil, "firewall-cmd", "--state")
	if err != nil || strings.TrimSpace(out) != "running" {
		return false, "", nil, nil
	}
	ports, err := f.h.Run(ctx, nil, "firewall-cmd", "--list-ports")
	if err != nil {
		return true, "", nil, err
	}
	var allowed []string
	for _, p := range strings.Fields(ports) {
		allowed = append(allowed, fromFirewalld(p))
	}
	services, err := f.h.Run(ctx, nil, "firewall-cmd", "--list-services")
	if err == nil && slices.Contains(strings.Fields(services), "ssh") {
		allowed = append(allowed, "22/tcp")
	}
	return true, "deny", allowed, nil
}

func (f *firewalld) enable(ctx context.Context, _ string) error {
	if _, err := f.h.Run(ctx, nil, "systemctl", "enable", "--now", "firewalld"); err != nil {
		return err
	}
	_, err := f.h.Run(ctx, nil, "firewall-cmd", "--reload")
	return err
}

func (f *firewalld) disable(ctx context.Context) error {
	_, err := f.h.Run(ctx, nil, "systemctl", "disable", "--now", "firewalld")
	return err
}

func (f *firewalld) allow(ctx context.Context, port string) error {
	// Permanent config; the runtime copy is refreshed by the reload in
	// enable. firewall-cmd needs the daemon running, so fall back to the
	// offline tool when it isn't.
	_, err := f.h.Run(ctx, nil, "firewall-cmd", "--permanent", "--add-port="+toFirewalld(port))
	if err != nil && f.h.Has("firewall-offline-cmd") {
		_, err = f.h.Run(ctx, nil, "firewall-offline-cmd", "--add-port="+toFirewalld(port))
	}
	return err
}

func (f *firewalld) removeAllow(ctx context.Context, port string) error {
	_, err := f.h.Run(ctx, nil, "firewall-cmd", "--permanent", "--remove-port="+toFirewalld(port))
	if err == nil {
		_, err = f.h.Run(ctx, nil, "firewall-cmd", "--reload")
	}
	return err
}
