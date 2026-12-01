// Package screenlock implements the "desktop.screenlock" domain for GNOME
// using a system dconf database with locked keys, so users can't change
// the settings in GNOME Settings. Devices without GNOME (headless
// Raspberry Pis, KDE laptops) report "unsupported".
package screenlock

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "desktop.screenlock"

// Settings for desktop.screenlock.
type Settings struct {
	// IdleDelaySeconds before the screen blanks. Default 300.
	IdleDelaySeconds *uint32 `json:"idle_delay_seconds,omitempty"`
	// LockDelaySeconds between blanking and locking. Default 0.
	LockDelaySeconds *uint32 `json:"lock_delay_seconds,omitempty"`
}

const (
	profilePath = "/etc/dconf/profile/user"
	keyfilePath = "/etc/dconf/db/local.d/00-linux-mdm-screenlock"
	locksPath   = "/etc/dconf/db/local.d/locks/00-linux-mdm-screenlock"
	dbPath      = "/etc/dconf/db/local"
)

const locks = `# Managed by linux-mdm. Do not edit.
/org/gnome/desktop/session/idle-delay
/org/gnome/desktop/screensaver/lock-enabled
/org/gnome/desktop/screensaver/lock-delay
`

func parse(raw json.RawMessage) (string, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return "", err
	}
	idle, lock := uint32(300), uint32(0)
	if s.IdleDelaySeconds != nil {
		idle = *s.IdleDelaySeconds
	}
	if s.LockDelaySeconds != nil {
		lock = *s.LockDelaySeconds
	}
	if idle == 0 {
		return "", fmt.Errorf("idle_delay_seconds must be greater than 0 (0 disables blanking)")
	}
	if idle > 3600 {
		return "", fmt.Errorf("idle_delay_seconds must be at most 3600")
	}
	return fmt.Sprintf(`# Managed by linux-mdm. Do not edit.
[org/gnome/desktop/session]
idle-delay=uint32 %d

[org/gnome/desktop/screensaver]
lock-enabled=true
lock-delay=uint32 %d
`, idle, lock), nil
}

// Plugin implements desktop.screenlock.
type Plugin struct{ Host sys.Host }

func New(h sys.Host) *Plugin     { return &Plugin{Host: h} }
func (p *Plugin) Domain() string { return Domain }

func (p *Plugin) gnome() bool {
	if p.Host.Has("gnome-shell") {
		return true
	}
	_, err := os.Stat(p.Host.Path("/usr/bin/gnome-shell"))
	return err == nil
}

func profileOK(content string) bool {
	lines := strings.Fields(content)
	return len(lines) > 0 && lines[0] == "user-db:user" && containsLine(lines, "system-db:local")
}

func containsLine(lines []string, s string) bool {
	for _, l := range lines {
		if l == s {
			return true
		}
	}
	return false
}

func mtime(path string) (int64, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	return st.ModTime().UnixNano(), true
}

func (p *Plugin) supported() *plugin.Result {
	if !p.gnome() {
		r := plugin.NotSupported("GNOME is not installed")
		return &r
	}
	if !p.Host.Has("dconf") {
		r := plugin.NotSupported("dconf is not installed")
		return &r
	}
	return nil
}

func (p *Plugin) Check(_ context.Context, raw json.RawMessage) plugin.Result {
	want, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if r := p.supported(); r != nil {
		return *r
	}
	prof, _, err := sys.ReadFileOr(p.Host.Path(profilePath))
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if !profileOK(prof) {
		return plugin.Drift("dconf user profile does not include the system database")
	}
	if got, _, _ := sys.ReadFileOr(p.Host.Path(keyfilePath)); got != want {
		return plugin.Drift("screen lock settings differ")
	}
	if got, _, _ := sys.ReadFileOr(p.Host.Path(locksPath)); got != locks {
		return plugin.Drift("screen lock settings are not locked")
	}
	db, ok := mtime(p.Host.Path(dbPath))
	kf, _ := mtime(p.Host.Path(keyfilePath))
	lk, _ := mtime(p.Host.Path(locksPath))
	if !ok || db < kf || db < lk {
		return plugin.Drift("dconf database is out of date")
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
	prof, exists, err := sys.ReadFileOr(p.Host.Path(profilePath))
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if !profileOK(prof) {
		newProf := "user-db:user\nsystem-db:local\n"
		if exists {
			// Keep any other system databases already configured.
			for _, l := range strings.Split(prof, "\n") {
				l = strings.TrimSpace(l)
				if l != "" && l != "user-db:user" && l != "system-db:local" {
					newProf += l + "\n"
				}
			}
		}
		if err := sys.WriteFileAtomic(p.Host.Path(profilePath), []byte(newProf), 0o644); err != nil {
			return plugin.Fail("write dconf profile: %v", err)
		}
	}
	if err := sys.WriteFileAtomic(p.Host.Path(keyfilePath), []byte(want), 0o644); err != nil {
		return plugin.Fail("write keyfile: %v", err)
	}
	if err := sys.WriteFileAtomic(p.Host.Path(locksPath), []byte(locks), 0o644); err != nil {
		return plugin.Fail("write locks: %v", err)
	}
	if _, err := p.Host.Run(ctx, nil, "dconf", "update"); err != nil {
		return plugin.Fail("dconf update: %v", err)
	}
	return p.Check(ctx, raw)
}

func (p *Plugin) StatusItems(context.Context) map[string]any {
	return map[string]any{"desktop.gnome": p.gnome()}
}

// Remove deletes the managed dconf key file and locks and rebuilds the
// database, so the user's own settings apply again. The dconf profile is
// left in place because other tools rely on the system database too.
func (p *Plugin) Remove(ctx context.Context) plugin.Result {
	removed := false
	for _, f := range []string{keyfilePath, locksPath} {
		err := os.Remove(p.Host.Path(f))
		if err == nil {
			removed = true
		} else if !os.IsNotExist(err) {
			return plugin.Fail("remove %s: %v", f, err)
		}
	}
	if removed && p.Host.Has("dconf") {
		if _, err := p.Host.Run(ctx, nil, "dconf", "update"); err != nil {
			return plugin.Fail("dconf update: %v", err)
		}
	}
	return plugin.Ok()
}
