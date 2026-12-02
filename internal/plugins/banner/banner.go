// Package banner implements the "system.banner" domain: a legal notice or
// warning shown before login (console, SSH, GNOME login screen) and after
// login (message of the day).
package banner

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/plugins/dconf"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "system.banner"

const (
	issue      = "/etc/issue"
	issueNet   = "/etc/issue.net"
	motd       = "/etc/motd"
	sshDropIn  = "/etc/ssh/sshd_config.d/01-linux-mdm-banner.conf"
	gdmKeyfile = "/etc/dconf/db/gdm.d/01-linux-mdm-banner"
	backupExt  = ".linux-mdm-orig"
)

// Settings for system.banner.
type Settings struct {
	Message    string `json:"message"`
	Console    bool   `json:"console,omitempty"`
	SSH        bool   `json:"ssh,omitempty"`
	GNOMELogin bool   `json:"gnome_login,omitempty"`
	AfterLogin bool   `json:"after_login,omitempty"`
}

func parse(raw json.RawMessage) (*Settings, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	s.Message = strings.TrimRight(strings.ReplaceAll(s.Message, "\r\n", "\n"), "\n ")
	if strings.TrimSpace(s.Message) == "" {
		return nil, fmt.Errorf("message is required")
	}
	if len(s.Message) > 4000 {
		return nil, fmt.Errorf("message must be at most 4000 characters")
	}
	if !s.Console && !s.SSH && !s.GNOMELogin && !s.AfterLogin {
		return nil, fmt.Errorf("choose at least one place to show the message")
	}
	return &s, nil
}

// Plugin implements system.banner.
type Plugin struct{ Host sys.Host }

func New(h sys.Host) *Plugin     { return &Plugin{Host: h} }
func (p *Plugin) Domain() string { return Domain }

// files returns the plain files the settings need. agetty expands
// backslash escapes in /etc/issue, so backslashes are doubled there.
func (p *Plugin) files(s *Settings) map[string]string {
	f := map[string]string{}
	msg := s.Message + "\n"
	if s.Console {
		f[issue] = strings.ReplaceAll(msg, `\`, `\\`) + "\n"
		f[issueNet] = msg
	}
	if s.SSH && p.Host.Has("sshd") {
		f[issueNet] = msg
		f[sshDropIn] = "# Managed by linux-mdm. Do not edit; changes are reverted.\nBanner " + issueNet + "\n"
	}
	if s.AfterLogin {
		f[motd] = msg
	}
	return f
}

func gdmFiles(s *Settings) dconf.Files {
	return dconf.Files{gdmKeyfile: dconf.Keyfile(map[string][][2]string{
		"org/gnome/login-screen": {{"banner-message-enable", "true"}, {"banner-message-text", dconf.String(s.Message)}},
	})}
}

func sorted(m map[string]string) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func (p *Plugin) Check(_ context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	files := p.files(s)
	for _, path := range sorted(files) {
		if got, _, _ := sys.ReadFileOr(p.Host.Path(path)); got != files[path] {
			return plugin.Drift("%s is missing or changed", path)
		}
	}
	if !s.SSH {
		if _, err := os.Stat(p.Host.Path(sshDropIn)); err == nil {
			return plugin.Drift("the SSH banner is still on")
		}
	}
	if s.GNOMELogin && dconf.Supported(p.Host) == nil {
		if r := dconf.Check(p.Host, dconf.GDM, gdmFiles(s), "login screen banner"); r.State != plugin.OK {
			return r
		}
	}
	var notes []string
	if s.SSH && !p.Host.Has("sshd") {
		notes = append(notes, "no SSH server")
	}
	if s.GNOMELogin && dconf.Supported(p.Host) != nil {
		notes = append(notes, "no GNOME login screen")
	}
	if len(notes) > 0 {
		return plugin.Result{State: plugin.OK, Reason: "skipped: " + strings.Join(notes, ", ")}
	}
	return plugin.Ok()
}

// backup keeps the distro's original file once, so Remove can restore it.
func (p *Plugin) backup(path string) {
	orig, ok, _ := sys.ReadFileOr(p.Host.Path(path))
	if _, err := os.Stat(p.Host.Path(path + backupExt)); ok && os.IsNotExist(err) && !strings.Contains(orig, "linux-mdm") {
		_ = sys.WriteFileAtomic(p.Host.Path(path+backupExt), []byte(orig), 0o644)
	}
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	files := p.files(s)
	for _, path := range sorted(files) {
		if path != sshDropIn {
			p.backup(path)
		}
		if err := sys.WriteFileAtomic(p.Host.Path(path), []byte(files[path]), 0o644); err != nil {
			return plugin.Fail("write %s: %v", path, err)
		}
	}
	_, hadSSH := files[sshDropIn]
	if !hadSSH {
		if err := os.Remove(p.Host.Path(sshDropIn)); err == nil {
			p.reloadSSH(ctx)
		}
	} else {
		if _, err := p.Host.Run(ctx, nil, "sshd", "-t"); err != nil {
			_ = os.Remove(p.Host.Path(sshDropIn))
			return plugin.Fail("sshd rejected the banner, rolled back: %v", err)
		}
		p.reloadSSH(ctx)
	}
	if s.GNOMELogin && dconf.Supported(p.Host) == nil {
		if err := dconf.Write(ctx, p.Host, dconf.GDM, gdmFiles(s)); err != nil {
			return plugin.Fail("%v", err)
		}
	} else if !s.GNOMELogin {
		if err := dconf.Remove(ctx, p.Host, gdmKeyfile); err != nil {
			return plugin.Fail("%v", err)
		}
	}
	return p.Check(ctx, raw)
}

func (p *Plugin) reloadSSH(ctx context.Context) {
	if _, err := p.Host.Run(ctx, nil, "systemctl", "reload-or-restart", "ssh.service"); err != nil {
		_, _ = p.Host.Run(ctx, nil, "systemctl", "reload-or-restart", "sshd.service")
	}
}

func (p *Plugin) StatusItems(context.Context) map[string]any { return nil }

// Remove restores the original files and turns the banners off.
func (p *Plugin) Remove(ctx context.Context) plugin.Result {
	for _, path := range []string{issue, issueNet, motd} {
		if orig, ok, _ := sys.ReadFileOr(p.Host.Path(path + backupExt)); ok {
			if err := sys.WriteFileAtomic(p.Host.Path(path), []byte(orig), 0o644); err != nil {
				return plugin.Fail("restore %s: %v", path, err)
			}
			_ = os.Remove(p.Host.Path(path + backupExt))
		}
	}
	if err := os.Remove(p.Host.Path(sshDropIn)); err == nil {
		p.reloadSSH(ctx)
	}
	if err := dconf.Remove(ctx, p.Host, gdmKeyfile); err != nil {
		return plugin.Fail("%v", err)
	}
	return plugin.Ok()
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }

// Schema describes system.banner for the console and server.
var Schema = catalog.Domain{
	Domain:    Domain,
	Title:     "Login banner",
	Category:  "Accounts and login",
	Summary:   "Show a legal notice or warning before people log in, and optionally after.",
	Platforms: "All distributions. The SSH and GNOME parts are skipped where there's no SSH server or GNOME.",
	OnRetire:  "The original files come back and the banners are removed.",
	Fields: []catalog.Field{
		{Key: "message", Type: catalog.Text, Label: "Message", Required: true, Placeholder: "Authorized use only. Activity on this device is monitored."},
		{Key: "console", Type: catalog.Bool, Label: "On the text console login"},
		{Key: "ssh", Type: catalog.Bool, Label: "Before SSH login"},
		{Key: "gnome_login", Type: catalog.Bool, Label: "On the GNOME login screen"},
		{Key: "after_login", Type: catalog.Bool, Label: "After login (message of the day)"},
	},
	Recommended: map[string]any{
		"message": "Authorized use only. Activity on this device may be monitored and recorded.",
		"console": true, "ssh": true, "gnome_login": true,
	},
}
