// Package sshd implements the "security.ssh" domain: OpenSSH server
// hardening through a drop-in file. The drop-in is named 00-... because
// sshd uses the first value it reads for each keyword, and distro or
// cloud-init drop-ins (50-cloud-init.conf) would otherwise win.
package sshd

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "security.ssh"

const (
	mainConfig = "/etc/ssh/sshd_config"
	dropIn     = "/etc/ssh/sshd_config.d/00-linux-mdm.conf"
)

// Settings for security.ssh. Unset fields are left to the distro default.
type Settings struct {
	// PermitRootLogin: "no", "prohibit-password" or "yes".
	PermitRootLogin string `json:"permit_root_login,omitempty"`
	// PasswordAuthentication: false forces key-based login.
	PasswordAuthentication *bool `json:"password_authentication,omitempty"`
	// X11Forwarding: usually false.
	X11Forwarding *bool `json:"x11_forwarding,omitempty"`
	// MaxAuthTries: 1-10.
	MaxAuthTries int `json:"max_auth_tries,omitempty"`
}

type setting struct{ keyword, value string }

func yesno(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func parse(raw json.RawMessage) ([]setting, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	var out []setting
	switch s.PermitRootLogin {
	case "":
	case "no", "prohibit-password", "yes":
		out = append(out, setting{"PermitRootLogin", s.PermitRootLogin})
	default:
		return nil, fmt.Errorf("permit_root_login must be no, prohibit-password or yes")
	}
	if s.PasswordAuthentication != nil {
		out = append(out, setting{"PasswordAuthentication", yesno(*s.PasswordAuthentication)})
		// Keyboard-interactive is the other way passwords get in.
		if !*s.PasswordAuthentication {
			out = append(out, setting{"KbdInteractiveAuthentication", "no"})
		}
	}
	if s.X11Forwarding != nil {
		out = append(out, setting{"X11Forwarding", yesno(*s.X11Forwarding)})
	}
	if s.MaxAuthTries != 0 {
		if s.MaxAuthTries < 1 || s.MaxAuthTries > 10 {
			return nil, fmt.Errorf("max_auth_tries must be 1-10")
		}
		out = append(out, setting{"MaxAuthTries", fmt.Sprint(s.MaxAuthTries)})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no SSH settings given")
	}
	return out, nil
}

func render(ss []setting) string {
	var b strings.Builder
	b.WriteString("# Managed by linux-mdm. Do not edit; changes are reverted.\n")
	for _, s := range ss {
		fmt.Fprintf(&b, "%s %s\n", s.keyword, s.value)
	}
	return b.String()
}

var includeRE = regexp.MustCompile(`(?mi)^\s*Include\s+/etc/ssh/sshd_config\.d/\*\.conf\s*$`)

// Plugin implements security.ssh.
type Plugin struct{ Host sys.Host }

func New(h sys.Host) *Plugin     { return &Plugin{Host: h} }
func (p *Plugin) Domain() string { return Domain }

func (p *Plugin) supported() *plugin.Result {
	if !p.Host.Has("sshd") {
		r := plugin.NotSupported("OpenSSH server is not installed")
		return &r
	}
	main, ok, _ := sys.ReadFileOr(p.Host.Path(mainConfig))
	if !ok {
		r := plugin.NotSupported("%s not found", mainConfig)
		return &r
	}
	if !includeRE.MatchString(main) {
		r := plugin.Fail("%s does not include /etc/ssh/sshd_config.d/*.conf", mainConfig)
		return &r
	}
	return nil
}

// effective returns sshd's effective configuration (lower-case keywords).
func (p *Plugin) effective(ctx context.Context) (map[string]string, error) {
	out, err := p.Host.Run(ctx, nil, "sshd", "-T")
	if err != nil {
		return nil, err
	}
	m := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok {
			m[strings.ToLower(k)] = v
		}
	}
	return m, nil
}

func (p *Plugin) Check(ctx context.Context, raw json.RawMessage) plugin.Result {
	want, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if r := p.supported(); r != nil {
		return *r
	}
	if got, _, _ := sys.ReadFileOr(p.Host.Path(dropIn)); got != render(want) {
		return plugin.Drift("%s is missing or changed", dropIn)
	}
	eff, err := p.effective(ctx)
	if err != nil {
		return plugin.Fail("sshd -T: %v", err)
	}
	for _, s := range want {
		if got := eff[strings.ToLower(s.keyword)]; got != s.value {
			return plugin.Drift("%s is %q, want %q (another config file overrides it)", s.keyword, got, s.value)
		}
	}
	return plugin.Ok()
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	want, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if r := p.supported(); r != nil {
		return *r
	}
	path := p.Host.Path(dropIn)
	prev, hadPrev, err := sys.ReadFileOr(path)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if err := sys.WriteFileAtomic(path, []byte(render(want)), 0o644); err != nil {
		return plugin.Fail("write %s: %v", dropIn, err)
	}
	// Validate the whole configuration; restore the old file if it's broken
	// so a bad push can never stop sshd from starting.
	if _, err := p.Host.Run(ctx, nil, "sshd", "-t"); err != nil {
		if hadPrev {
			_ = sys.WriteFileAtomic(path, []byte(prev), 0o644)
		} else {
			_ = os.Remove(path)
		}
		return plugin.Fail("sshd rejected the configuration, rolled back: %v", err)
	}
	// Debian/Ubuntu call the unit ssh, Fedora calls it sshd. With socket
	// activation (Ubuntu 24.04) there may be no running service; new
	// connections read the new config anyway.
	if _, err := p.Host.Run(ctx, nil, "systemctl", "reload-or-restart", "ssh.service"); err != nil {
		_, _ = p.Host.Run(ctx, nil, "systemctl", "reload-or-restart", "sshd.service")
	}
	return p.Check(ctx, raw)
}

func (p *Plugin) StatusItems(ctx context.Context) map[string]any {
	items := map[string]any{"ssh.server_installed": p.Host.Has("sshd")}
	if eff, err := p.effective(ctx); err == nil {
		items["ssh.password_authentication"] = eff["passwordauthentication"] == "yes"
		items["ssh.permit_root_login"] = eff["permitrootlogin"]
	}
	return items
}

// Remove deletes the managed drop-in and reloads sshd.
func (p *Plugin) Remove(ctx context.Context) plugin.Result {
	err := os.Remove(p.Host.Path(dropIn))
	if os.IsNotExist(err) {
		return plugin.Ok()
	}
	if err != nil {
		return plugin.Fail("remove %s: %v", dropIn, err)
	}
	if _, err := p.Host.Run(ctx, nil, "systemctl", "reload-or-restart", "ssh.service"); err != nil {
		_, _ = p.Host.Run(ctx, nil, "systemctl", "reload-or-restart", "sshd.service")
	}
	return plugin.Ok()
}
