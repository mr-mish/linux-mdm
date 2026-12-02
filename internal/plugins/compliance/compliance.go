// Package compliance implements checks that report whether a device meets
// a requirement the agent can't safely change on its own: disk encryption
// ("compliance.encryption") and mandatory access control
// ("security.mac"), where turning SELinux to enforcing is the one fix it
// does make.
package compliance

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/plugins/kvfile"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const (
	EncryptionDomain = "compliance.encryption"
	MACDomain        = "security.mac"
)

// EncryptionSettings for compliance.encryption.
type EncryptionSettings struct {
	RequireRoot bool `json:"require_root_encrypted"`
	RequireSwap bool `json:"require_swap_encrypted,omitempty"`
}

// Encryption implements compliance.encryption.
type Encryption struct{ Host sys.Host }

func NewEncryption(h sys.Host) *Encryption { return &Encryption{Host: h} }
func (p *Encryption) Domain() string       { return EncryptionDomain }

// encrypted reports whether the block device holding src sits on a
// dm-crypt (LUKS) layer. ok is false when it can't be determined.
func (p *Encryption) encrypted(ctx context.Context, src string) (enc, ok bool) {
	if src == "" || !strings.HasPrefix(src, "/dev/") {
		return false, false
	}
	out, err := p.Host.Run(ctx, nil, "lsblk", "-s", "-n", "-o", "TYPE", src)
	if err != nil {
		return false, false
	}
	for _, t := range strings.Fields(out) {
		if t == "crypt" {
			return true, true
		}
	}
	return false, true
}

func (p *Encryption) rootSource(ctx context.Context) string {
	out, err := p.Host.Run(ctx, nil, "findmnt", "-n", "-o", "SOURCE", "/")
	if err != nil {
		return ""
	}
	// Btrfs shows subvolumes as /dev/x[/@]; keep the device.
	src, _, _ := strings.Cut(strings.TrimSpace(out), "[")
	return src
}

func (p *Encryption) swaps() []string {
	c, _, _ := sys.ReadFileOr(p.Host.Path("/proc/swaps"))
	var out []string
	for i, l := range strings.Split(c, "\n") {
		if f := strings.Fields(l); i > 0 && len(f) > 1 {
			out = append(out, f[0])
		}
	}
	return out
}

func (p *Encryption) Check(ctx context.Context, raw json.RawMessage) plugin.Result {
	var s EncryptionSettings
	if err := plugin.Decode(raw, &s); err != nil {
		return plugin.Fail("%v", err)
	}
	if !p.Host.Has("lsblk") || !p.Host.Has("findmnt") {
		return plugin.NotSupported("lsblk and findmnt are not installed")
	}
	if s.RequireRoot {
		enc, ok := p.encrypted(ctx, p.rootSource(ctx))
		if !ok {
			return plugin.NotSupported("can't tell how the root file system is stored")
		}
		if !enc {
			return plugin.Drift("the root file system is not encrypted; encrypting it needs a reinstall")
		}
	}
	if s.RequireSwap {
		for _, sw := range p.swaps() {
			if strings.HasPrefix(sw, "/dev/zram") {
				continue // compressed RAM, never written to disk
			}
			if enc, ok := p.encrypted(ctx, sw); ok && !enc {
				return plugin.Drift("swap %s is not encrypted", sw)
			}
		}
	}
	return plugin.Ok()
}

// Apply can't encrypt a disk in place; it reports the same as Check.
func (p *Encryption) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	return p.Check(ctx, raw)
}

func (p *Encryption) StatusItems(ctx context.Context) map[string]any {
	if !p.Host.Has("lsblk") || !p.Host.Has("findmnt") {
		return nil
	}
	if enc, ok := p.encrypted(ctx, p.rootSource(ctx)); ok {
		return map[string]any{"disk.root_encrypted": enc}
	}
	return nil
}

// ValidateEncryption checks settings without a host.
func ValidateEncryption(raw json.RawMessage) error {
	var s EncryptionSettings
	return plugin.Decode(raw, &s)
}

// EncryptionSchema describes compliance.encryption.
var EncryptionSchema = catalog.Domain{
	Domain:    EncryptionDomain,
	Title:     "Disk encryption check",
	Category:  "Compliance",
	Summary:   "Report devices whose disks aren't encrypted with LUKS. The agent can't encrypt an existing disk, so these devices show as drifted until they're reinstalled with encryption.",
	Platforms: "All distributions.",
	Fields: []catalog.Field{
		{Key: "require_root_encrypted", Type: catalog.Bool, Label: "Require an encrypted root file system"},
		{Key: "require_swap_encrypted", Type: catalog.Bool, Label: "Require encrypted swap", Help: "Compressed RAM swap (zram) counts as encrypted."},
	},
	Recommended: map[string]any{"require_root_encrypted": true},
}

// MACSettings for security.mac.
type MACSettings struct {
	RequireEnforcing bool `json:"require_enforcing"`
}

// MAC implements security.mac: SELinux on Fedora, AppArmor elsewhere.
type MAC struct{ Host sys.Host }

func NewMAC(h sys.Host) *MAC  { return &MAC{Host: h} }
func (p *MAC) Domain() string { return MACDomain }

const selinuxConfig = "/etc/selinux/config"

// state returns the active system and its mode: ("selinux",
// "enforcing"|"permissive"|"disabled"), ("apparmor", "enabled"|"disabled")
// or ("", "").
func (p *MAC) state(ctx context.Context) (string, string) {
	if p.Host.Has("getenforce") {
		out, _ := p.Host.Run(ctx, nil, "getenforce")
		return "selinux", strings.ToLower(strings.TrimSpace(out))
	}
	if v, ok, _ := sys.ReadFileOr(p.Host.Path("/sys/module/apparmor/parameters/enabled")); ok {
		if strings.TrimSpace(v) == "Y" {
			return "apparmor", "enabled"
		}
		return "apparmor", "disabled"
	}
	if _, ok, _ := sys.ReadFileOr(p.Host.Path(selinuxConfig)); ok {
		return "selinux", "disabled"
	}
	return "", ""
}

func (p *MAC) Check(ctx context.Context, raw json.RawMessage) plugin.Result {
	var s MACSettings
	if err := plugin.Decode(raw, &s); err != nil {
		return plugin.Fail("%v", err)
	}
	if !s.RequireEnforcing {
		return plugin.Ok()
	}
	sys_, mode := p.state(ctx)
	switch {
	case sys_ == "":
		return plugin.Drift("neither SELinux nor AppArmor is available")
	case sys_ == "selinux" && mode != "enforcing":
		return plugin.Drift("SELinux is %s", mode)
	case sys_ == "selinux":
		cfg, _, _ := sys.ReadFileOr(p.Host.Path(selinuxConfig))
		if v, _ := kvfile.Get(cfg, "SELINUX"); v != "enforcing" {
			return plugin.Drift("SELinux is enforcing now but set to %q at boot", v)
		}
	case mode != "enabled":
		return plugin.Drift("AppArmor is disabled in the kernel; add apparmor=1 security=apparmor to the kernel command line")
	}
	return plugin.Ok()
}

// Apply switches SELinux to enforcing now and at boot. SELinux that is
// disabled entirely, and AppArmor, need a kernel command line change and a
// restart, so those are only reported.
func (p *MAC) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	r := p.Check(ctx, raw)
	if r.State != plugin.Drifted {
		return r
	}
	sys_, mode := p.state(ctx)
	if sys_ != "selinux" || mode == "disabled" {
		return r
	}
	if mode == "permissive" {
		if _, err := p.Host.Run(ctx, nil, "setenforce", "1"); err != nil {
			return plugin.Fail("setenforce 1: %v", err)
		}
	}
	cfg, ok, _ := sys.ReadFileOr(p.Host.Path(selinuxConfig))
	if ok {
		if v, _ := kvfile.Get(cfg, "SELINUX"); v != "enforcing" {
			var lines []string
			for _, l := range strings.Split(cfg, "\n") {
				if strings.HasPrefix(strings.TrimSpace(l), "SELINUX=") {
					l = "SELINUX=enforcing"
				}
				lines = append(lines, l)
			}
			if err := sys.WriteFileAtomic(p.Host.Path(selinuxConfig), []byte(strings.Join(lines, "\n")), 0o644); err != nil {
				return plugin.Fail("write %s: %v", selinuxConfig, err)
			}
		}
	}
	return p.Check(ctx, raw)
}

func (p *MAC) StatusItems(ctx context.Context) map[string]any {
	s, mode := p.state(ctx)
	if s == "" {
		return map[string]any{"security.mac": "none"}
	}
	return map[string]any{"security.mac": s + ":" + mode}
}

// ValidateMAC checks settings without a host.
func ValidateMAC(raw json.RawMessage) error {
	var s MACSettings
	return plugin.Decode(raw, &s)
}

// MACSchema describes security.mac.
var MACSchema = catalog.Domain{
	Domain:    MACDomain,
	Title:     "SELinux and AppArmor",
	Category:  "Compliance",
	Summary:   "Require mandatory access control: SELinux enforcing on Fedora, AppArmor enabled on Ubuntu and Debian. Permissive SELinux is switched to enforcing; anything else is reported.",
	Platforms: "Fedora (SELinux); Ubuntu, Debian and Raspberry Pi OS (AppArmor).",
	OnRetire:  "Stays as it is.",
	Fields: []catalog.Field{
		{Key: "require_enforcing", Type: catalog.Bool, Label: "Require SELinux enforcing or AppArmor enabled"},
	},
	Recommended: map[string]any{"require_enforcing": true},
}
