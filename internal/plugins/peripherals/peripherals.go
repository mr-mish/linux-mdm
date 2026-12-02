// Package peripherals implements the "devices.peripherals" domain: block
// classes of hardware (USB storage, Bluetooth, webcams, ...) by stopping
// their kernel modules from loading, through a modprobe.d file.
package peripherals

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "devices.peripherals"

const confPath = "/etc/modprobe.d/linux-mdm-peripherals.conf"

type class struct {
	key, label, help string
	modules          []string
	// unit is a systemd service to stop and disable along with the modules.
	unit string
}

var classes = []class{
	{"block_usb_storage", "Block USB storage", "USB drives, card readers and phones in storage mode. Keyboards, mice and other USB devices keep working.", []string{"usb_storage", "uas"}, ""},
	{"block_bluetooth", "Block Bluetooth", "Turns off the Bluetooth stack and service.", []string{"bluetooth", "btusb"}, "bluetooth.service"},
	{"block_webcam", "Block webcams", "USB video class cameras, which covers almost all built-in and USB webcams.", []string{"uvcvideo"}, ""},
	{"block_firewire", "Block FireWire", "Blocks FireWire controllers, which can read memory directly.", []string{"firewire_core", "firewire_ohci", "firewire_sbp2"}, ""},
	{"block_thunderbolt", "Block Thunderbolt", "Blocks Thunderbolt controllers. Docks and displays on Thunderbolt stop working; USB-C ports keep working as USB.", []string{"thunderbolt"}, ""},
	{"block_sd_cards", "Block SD card readers", "Built-in SD and MMC readers. Don't use on Raspberry Pis that boot from an SD card.", []string{"mmc_block", "sdhci_pci", "rtsx_pci_sdmmc"}, ""},
	{"block_optical_drives", "Block CD and DVD drives", "", []string{"sr_mod"}, ""},
}

// Settings maps each class key to whether it is blocked.
type Settings map[string]bool

func parse(raw json.RawMessage) ([]class, error) {
	var s Settings
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("invalid settings: %w", err)
	}
	var out []class
	for k := range s {
		found := false
		for _, c := range classes {
			found = found || c.key == k
		}
		if !found {
			return nil, fmt.Errorf("invalid settings: unknown peripheral %q", k)
		}
	}
	for _, c := range classes {
		if s[c.key] {
			out = append(out, c)
		}
	}
	return out, nil
}

func render(cs []class) string {
	var b strings.Builder
	b.WriteString("# Managed by linux-mdm. Do not edit; changes are reverted.\n")
	for _, c := range cs {
		fmt.Fprintf(&b, "# %s\n", c.label)
		for _, m := range c.modules {
			fmt.Fprintf(&b, "blacklist %s\ninstall %s /bin/false\n", m, m)
		}
	}
	return b.String()
}

// Plugin implements devices.peripherals.
type Plugin struct{ Host sys.Host }

func New(h sys.Host) *Plugin     { return &Plugin{Host: h} }
func (p *Plugin) Domain() string { return Domain }

// loaded returns the loaded kernel modules.
func (p *Plugin) loaded() map[string]bool {
	m := map[string]bool{}
	out, _, _ := sys.ReadFileOr(p.Host.Path("/proc/modules"))
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 0 {
			m[f[0]] = true
		}
	}
	return m
}

func (p *Plugin) stillLoaded(cs []class) []string {
	ld := p.loaded()
	var out []string
	for _, c := range cs {
		for _, m := range c.modules {
			if ld[m] {
				out = append(out, m)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (p *Plugin) unitActive(ctx context.Context, unit string) bool {
	if !p.Host.Has("systemctl") || !sys.SystemdRunning(p.Host) {
		return false
	}
	out, _ := p.Host.Run(ctx, nil, "systemctl", "is-active", unit)
	return strings.TrimSpace(out) == "active"
}

func (p *Plugin) Check(ctx context.Context, raw json.RawMessage) plugin.Result {
	cs, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if got, _, _ := sys.ReadFileOr(p.Host.Path(confPath)); got != render(cs) {
		return plugin.Drift("%s is missing or changed", confPath)
	}
	if mods := p.stillLoaded(cs); len(mods) > 0 {
		return plugin.Drift("blocked but still loaded: %s (in use; unloads when the device is unplugged or after a reboot)", strings.Join(mods, ", "))
	}
	for _, c := range cs {
		if c.unit != "" && p.unitActive(ctx, c.unit) {
			return plugin.Drift("%s is running", c.unit)
		}
	}
	return plugin.Ok()
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	cs, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if err := sys.WriteFileAtomic(p.Host.Path(confPath), []byte(render(cs)), 0o644); err != nil {
		return plugin.Fail("write %s: %v", confPath, err)
	}
	for _, c := range cs {
		if c.unit != "" && p.Host.Has("systemctl") && sys.SystemdRunning(p.Host) {
			// The unit may not exist (no BlueZ installed); that's fine.
			_, _ = p.Host.Run(ctx, nil, "systemctl", "disable", "--now", c.unit)
		}
	}
	// Unload what is loaded now. A module in use stays until the device is
	// unplugged; Check reports that.
	if mods := p.stillLoaded(cs); len(mods) > 0 && p.Host.Has("modprobe") {
		for _, m := range mods {
			_, _ = p.Host.Run(ctx, nil, "modprobe", "-r", m)
		}
	}
	return p.Check(ctx, raw)
}

func (p *Plugin) StatusItems(context.Context) map[string]any {
	ld := p.loaded()
	return map[string]any{
		"hardware.bluetooth_loaded":   ld["bluetooth"],
		"hardware.usb_storage_loaded": ld["usb_storage"],
		"hardware.webcam_loaded":      ld["uvcvideo"],
	}
}

// Remove allows the hardware again. Modules load the next time a device
// is plugged in; services stay as they are.
func (p *Plugin) Remove(context.Context) plugin.Result {
	if err := os.Remove(p.Host.Path(confPath)); err != nil && !os.IsNotExist(err) {
		return plugin.Fail("remove %s: %v", confPath, err)
	}
	return plugin.Ok()
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }

// Schema describes devices.peripherals for the console and server.
var Schema = func() catalog.Domain {
	d := catalog.Domain{
		Domain:      Domain,
		Title:       "Peripherals",
		Category:    "Peripherals",
		Summary:     "Block USB storage, Bluetooth, webcams and other hardware for every user, by stopping the kernel drivers from loading.",
		Platforms:   "All distributions. Hardware already in use is blocked once it's unplugged or the device restarts.",
		OnRetire:    "Removed; the hardware works again.",
		Recommended: map[string]any{"block_usb_storage": true, "block_firewire": true},
	}
	for _, c := range classes {
		d.Fields = append(d.Fields, catalog.Field{Key: c.key, Type: catalog.Bool, Label: c.label, Help: c.help})
	}
	return d
}()
