// Package lockdown implements the "desktop.lockdown" domain: GNOME
// restrictions (USB automount, camera, microphone, printing, user
// switching and more) set in the system dconf database and locked, so
// users can't change them.
package lockdown

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/plugins/dconf"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "desktop.lockdown"

const (
	keyfilePath = "/etc/dconf/db/local.d/00-linux-mdm-lockdown"
	locksPath   = "/etc/dconf/db/local.d/locks/00-linux-mdm-lockdown"
)

// restriction maps one setting to the dconf keys it sets.
type restriction struct {
	key, label, help string
	keys             map[string][][2]string
}

var restrictions = []restriction{
	{"disable_usb_automount", "Don't mount USB drives automatically", "Inserted drives are not mounted or opened until the user does it in Files.",
		map[string][][2]string{"org/gnome/desktop/media-handling": {{"automount", "false"}, {"automount-open", "false"}, {"autorun-never", "true"}}}},
	{"disable_camera", "Block the camera in apps", "Apps that use the desktop camera portal can't use the camera. Use Peripherals to block it for everything.",
		map[string][][2]string{"org/gnome/desktop/privacy": {{"disable-camera", "true"}}}},
	{"disable_microphone", "Block the microphone in apps", "Apps that respect GNOME privacy settings can't record.",
		map[string][][2]string{"org/gnome/desktop/privacy": {{"disable-microphone", "true"}}}},
	{"disable_printing", "Block printing", "Hides printing and printer setup in GNOME apps.",
		map[string][][2]string{"org/gnome/desktop/lockdown": {{"disable-printing", "true"}, {"disable-print-setup", "true"}}}},
	{"disable_user_switching", "Block user switching", "",
		map[string][][2]string{"org/gnome/desktop/lockdown": {{"disable-user-switching", "true"}}}},
	{"disable_lock_screen_notifications", "Hide notifications on the lock screen", "",
		map[string][][2]string{"org/gnome/desktop/notifications": {{"show-in-lock-screen", "false"}}}},
	{"disable_location", "Turn off location services", "",
		map[string][][2]string{"org/gnome/system/location": {{"enabled", "false"}}}},
	{"disable_recent_files", "Don't keep a history of recent files", "",
		map[string][][2]string{"org/gnome/desktop/privacy": {{"remember-recent-files", "false"}}}},
	{"disable_run_command", "Block the Alt+F2 run dialog", "Doesn't block terminals.",
		map[string][][2]string{"org/gnome/desktop/lockdown": {{"disable-command-line", "true"}}}},
}

func parse(raw json.RawMessage) (map[string][][2]string, error) {
	var s map[string]bool
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("invalid settings: %w", err)
	}
	known := map[string]restriction{}
	for _, r := range restrictions {
		known[r.key] = r
	}
	groups := map[string][][2]string{}
	for k, on := range s {
		r, ok := known[k]
		if !ok {
			return nil, fmt.Errorf("invalid settings: unknown restriction %q", k)
		}
		if !on {
			continue
		}
		for g, kvs := range r.keys {
			groups[g] = append(groups[g], kvs...)
		}
	}
	for g := range groups {
		sortPairs(groups[g])
	}
	return groups, nil
}

func sortPairs(kv [][2]string) {
	for i := 1; i < len(kv); i++ {
		for j := i; j > 0 && kv[j][0] < kv[j-1][0]; j-- {
			kv[j], kv[j-1] = kv[j-1], kv[j]
		}
	}
}

func files(groups map[string][][2]string) dconf.Files {
	return dconf.Files{keyfilePath: dconf.Keyfile(groups), locksPath: dconf.Locks(groups)}
}

// Plugin implements desktop.lockdown.
type Plugin struct{ Host sys.Host }

func New(h sys.Host) *Plugin     { return &Plugin{Host: h} }
func (p *Plugin) Domain() string { return Domain }

func (p *Plugin) Check(_ context.Context, raw json.RawMessage) plugin.Result {
	groups, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if r := dconf.Supported(p.Host); r != nil {
		return *r
	}
	return dconf.Check(p.Host, dconf.User, files(groups), "desktop restrictions")
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	groups, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if r := dconf.Supported(p.Host); r != nil {
		return *r
	}
	if err := dconf.Write(ctx, p.Host, dconf.User, files(groups)); err != nil {
		return plugin.Fail("%v", err)
	}
	return p.Check(ctx, raw)
}

func (p *Plugin) StatusItems(context.Context) map[string]any { return nil }

// Remove takes the restrictions off.
func (p *Plugin) Remove(ctx context.Context) plugin.Result {
	if err := dconf.Remove(ctx, p.Host, keyfilePath, locksPath); err != nil {
		return plugin.Fail("%v", err)
	}
	return plugin.Ok()
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }

// Schema describes desktop.lockdown for the console and server.
var Schema = func() catalog.Domain {
	d := catalog.Domain{
		Domain:    Domain,
		Title:     "GNOME desktop restrictions",
		Category:  "Desktop",
		Summary:   "Lock down GNOME: USB automount, camera and microphone, printing, user switching and more. Users can't change these in Settings.",
		Platforms: "GNOME desktops. Devices without GNOME report unsupported.",
		OnRetire:  "Removed; users' own settings apply again.",
		Recommended: map[string]any{
			"disable_usb_automount": true, "disable_lock_screen_notifications": true, "disable_user_switching": true,
		},
	}
	for _, r := range restrictions {
		d.Fields = append(d.Fields, catalog.Field{Key: r.key, Type: catalog.Bool, Label: r.label, Help: r.help})
	}
	return d
}()
