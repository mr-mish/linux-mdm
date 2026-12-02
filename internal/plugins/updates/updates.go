// Package updates implements the "system.updates" domain: automatic
// security updates with unattended-upgrades on Debian-family systems and
// dnf-automatic on Fedora.
package updates

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/plugins/packages"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "system.updates"

const (
	aptPeriodic  = "/etc/apt/apt.conf.d/20auto-upgrades"
	aptUnattend  = "/etc/apt/apt.conf.d/52linux-mdm-unattended-upgrades"
	aptTimer     = "apt-daily-upgrade.timer"
	dnfConf      = "/etc/dnf/automatic.conf"
	overrideName = "linux-mdm.conf"
	header       = "// Managed by linux-mdm. Do not edit; changes are reverted.\n"
)

// dnfTimers are the dnf-automatic timers, newest first (dnf5 on Fedora 41+).
var dnfTimers = []string{"dnf5-automatic.timer", "dnf-automatic.timer"}

// Settings for system.updates.
type Settings struct {
	// Automatic turns automatic security updates on or off.
	Automatic bool `json:"automatic_security_updates"`
	// AutoReboot restarts the device after an update that needs it.
	AutoReboot bool `json:"auto_reboot,omitempty"`
	// Time is when updates run each day, "HH:MM" local time.
	Time string `json:"update_time,omitempty"`
}

var timeRE = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

func parse(raw json.RawMessage) (*Settings, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	if s.Time != "" && !timeRE.MatchString(s.Time) {
		return nil, fmt.Errorf("update_time must be HH:MM, for example 03:30")
	}
	return &s, nil
}

// Plugin implements system.updates.
type Plugin struct {
	Host sys.Host
	M    *packages.Manager
}

func New(h sys.Host) *Plugin     { return &Plugin{Host: h, M: packages.NewManager(h)} }
func (p *Plugin) Domain() string { return Domain }

func b(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}

// files returns the files the settings need on this family.
func (p *Plugin) files(s *Settings, timer string) map[string]string {
	f := map[string]string{}
	if p.M.Family == "debian" {
		f[aptPeriodic] = header + fmt.Sprintf("APT::Periodic::Update-Package-Lists \"%s\";\nAPT::Periodic::Unattended-Upgrade \"%s\";\n", b(s.Automatic, "1", "0"), b(s.Automatic, "1", "0"))
		f[aptUnattend] = header + fmt.Sprintf("Unattended-Upgrade::Automatic-Reboot \"%s\";\nUnattended-Upgrade::Automatic-Reboot-Time \"now\";\n", b(s.AutoReboot, "true", "false"))
	} else {
		f[dnfConf] = strings.ReplaceAll(header, "//", "#") + fmt.Sprintf("[commands]\nupgrade_type = security\ndownload_updates = yes\napply_updates = %s\nreboot = %s\n\n[emitters]\nemit_via = stdio\n",
			b(s.Automatic, "yes", "no"), b(s.AutoReboot, "when-needed", "never"))
	}
	if s.Time != "" && timer != "" {
		f[overridePath(timer)] = strings.ReplaceAll(header, "//", "#") + "[Timer]\nOnCalendar=\nOnCalendar=*-*-* " + s.Time + "\nRandomizedDelaySec=10m\n"
	}
	return f
}

func overridePath(timer string) string { return "/etc/systemd/system/" + timer + ".d/" + overrideName }

func (p *Plugin) pkg() string {
	if p.M.Family == "debian" {
		return "unattended-upgrades"
	}
	return "dnf-automatic"
}

// installed reports whether the update tool is installed. On Fedora 41+
// dnf5-plugin-automatic provides dnf-automatic.
func (p *Plugin) installed(ctx context.Context) bool {
	if p.M.Family == "fedora" {
		_, err := p.Host.Run(ctx, nil, "rpm", "-q", "--whatprovides", "dnf-automatic")
		return err == nil
	}
	return p.M.Installed(ctx, p.pkg())
}

// timer returns the systemd timer that runs updates, or "" if none is
// installed.
func (p *Plugin) timer(ctx context.Context) string {
	if !sys.SystemdRunning(p.Host) {
		return ""
	}
	if p.M.Family == "debian" {
		return aptTimer
	}
	for _, t := range dnfTimers {
		out, _ := p.Host.Run(ctx, nil, "systemctl", "list-unit-files", "--no-legend", t)
		if strings.TrimSpace(out) != "" {
			return t
		}
	}
	return ""
}

func (p *Plugin) timerEnabled(ctx context.Context, t string) bool {
	out, _ := p.Host.Run(ctx, nil, "systemctl", "is-enabled", t)
	return strings.TrimSpace(out) == "enabled"
}

func (p *Plugin) Check(ctx context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if err := p.M.Supported(); err != nil {
		return plugin.NotSupported("%v", err)
	}
	if s.Automatic && !p.installed(ctx) {
		return plugin.Drift("%s is not installed", p.pkg())
	}
	t := p.timer(ctx)
	for path, want := range p.files(s, t) {
		if got, _, _ := sys.ReadFileOr(p.Host.Path(path)); got != want {
			return plugin.Drift("%s is missing or changed", path)
		}
	}
	if s.Time == "" && t != "" {
		if _, err := os.Stat(p.Host.Path(overridePath(t))); err == nil {
			return plugin.Drift("an old update time is still set")
		}
	}
	if s.Automatic {
		if !sys.SystemdRunning(p.Host) {
			return plugin.Result{State: plugin.OK, Reason: "systemd isn't running, so the update timer wasn't checked"}
		}
		if t == "" {
			return plugin.Drift("no automatic update timer is installed")
		}
		if !p.timerEnabled(ctx, t) {
			return plugin.Drift("%s is not enabled", t)
		}
	}
	return plugin.Ok()
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if err := p.M.Supported(); err != nil {
		return plugin.NotSupported("%v", err)
	}
	if s.Automatic && !p.installed(ctx) {
		if err := p.M.Install(ctx, p.pkg()); err != nil {
			return plugin.Fail("install %s: %v", p.pkg(), err)
		}
	}
	t := p.timer(ctx)
	for path, content := range p.files(s, t) {
		if err := sys.WriteFileAtomic(p.Host.Path(path), []byte(content), 0o644); err != nil {
			return plugin.Fail("write %s: %v", path, err)
		}
	}
	if t != "" {
		if s.Time == "" {
			_ = os.Remove(p.Host.Path(overridePath(t)))
		}
		if _, err := p.Host.Run(ctx, nil, "systemctl", "daemon-reload"); err != nil {
			return plugin.Fail("systemctl daemon-reload: %v", err)
		}
		if s.Automatic && !p.timerEnabled(ctx, t) {
			if _, err := p.Host.Run(ctx, nil, "systemctl", "enable", "--now", t); err != nil {
				return plugin.Fail("enable %s: %v", t, err)
			}
		}
		if !s.Automatic && p.M.Family == "fedora" && p.timerEnabled(ctx, t) {
			if _, err := p.Host.Run(ctx, nil, "systemctl", "disable", "--now", t); err != nil {
				return plugin.Fail("disable %s: %v", t, err)
			}
		}
	}
	return p.Check(ctx, raw)
}

func (p *Plugin) StatusItems(ctx context.Context) map[string]any {
	items := map[string]any{}
	if p.M.Supported() != nil {
		return items
	}
	if p.M.Family == "debian" {
		c, _, _ := sys.ReadFileOr(p.Host.Path(aptPeriodic))
		items["updates.automatic"] = strings.Contains(c, `Unattended-Upgrade "1"`) && p.installed(ctx)
	} else if t := p.timer(ctx); t != "" {
		items["updates.automatic"] = p.timerEnabled(ctx, t)
	} else {
		items["updates.automatic"] = false
	}
	if _, err := os.Stat(p.Host.Path("/var/run/reboot-required")); err == nil {
		items["updates.reboot_required"] = true
	} else {
		items["updates.reboot_required"] = false
	}
	return items
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }

// Schema describes system.updates for the console and server.
var Schema = catalog.Domain{
	Domain:    Domain,
	Title:     "Automatic updates",
	Category:  "Software",
	Summary:   "Install security updates automatically every day, and optionally restart when an update needs it.",
	Platforms: "unattended-upgrades on Ubuntu, Debian and Raspberry Pi OS; dnf-automatic on Fedora. Installed if missing.",
	OnRetire:  "Update settings stay as they are.",
	Fields: []catalog.Field{
		{Key: "automatic_security_updates", Type: catalog.Bool, Label: "Install security updates automatically", Required: true},
		{Key: "auto_reboot", Type: catalog.Bool, Label: "Restart automatically when needed", Help: "Restarts right after an update that needs it, at the update time."},
		{Key: "update_time", Type: catalog.String, Label: "Update time", Help: "Local time on the device, every day. Empty keeps the distro's schedule.", Pattern: `([01][0-9]|2[0-3]):[0-5][0-9]`, PatternHelp: "use HH:MM, for example 03:30", Placeholder: "03:30"},
	},
	Recommended: map[string]any{"automatic_security_updates": true, "auto_reboot": false},
}
