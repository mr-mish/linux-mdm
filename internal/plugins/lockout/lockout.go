// Package lockout implements the "security.lockout" domain: lock an
// account after repeated failed logins, with pam_faillock. Settings go to
// /etc/security/faillock.conf; the PAM module is enabled with authselect
// on Fedora and pam-auth-update on Debian-family systems.
package lockout

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/plugins/kvfile"
	"github.com/mr-mish/linux-mdm/internal/plugins/packages"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "security.lockout"

const (
	confPath = "/etc/security/faillock.conf"
	// pam-auth-update profiles (Debian family), as in the CIS benchmarks:
	// preauth before pam_unix, authfail after it, and the account check.
	profileDir    = "/usr/share/pam-configs/"
	profileFail   = "linux-mdm-faillock"
	profileNotify = "linux-mdm-faillock-notify"
	commonAuth    = "/etc/pam.d/common-auth"
	systemAuth    = "/etc/pam.d/system-auth"
)

const profileFailContent = `Name: linux-mdm: lock accounts after failed logins (pam_faillock)
Default: yes
Priority: 0
Auth-Type: Primary
Auth:
	[default=die] pam_faillock.so authfail
`

const profileNotifyContent = `Name: linux-mdm: count failed logins and reset on success (pam_faillock)
Default: yes
Priority: 1024
Auth-Type: Primary
Auth:
	requisite pam_faillock.so preauth
Account-Type: Primary
Account:
	required pam_faillock.so
`

// Settings for security.lockout.
type Settings struct {
	// MaxAttempts failed logins lock the account.
	MaxAttempts int `json:"max_attempts"`
	// UnlockAfterMinutes; 0 means only an admin can unlock (faillock --reset).
	UnlockAfterMinutes *int `json:"unlock_after_minutes,omitempty"`
	// WindowMinutes is how long failures count. Default 15.
	WindowMinutes *int `json:"window_minutes,omitempty"`
	// IncludeRoot locks root too.
	IncludeRoot bool `json:"include_root,omitempty"`
}

func parse(raw json.RawMessage) ([]kvfile.Pair, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	if s.MaxAttempts < 1 || s.MaxAttempts > 20 {
		return nil, fmt.Errorf("max_attempts must be between 1 and 20")
	}
	unlock, window := 15, 15
	if s.UnlockAfterMinutes != nil {
		unlock = *s.UnlockAfterMinutes
	}
	if s.WindowMinutes != nil {
		window = *s.WindowMinutes
	}
	if unlock < 0 || unlock > 1440 {
		return nil, fmt.Errorf("unlock_after_minutes must be between 0 and 1440")
	}
	if window < 1 || window > 1440 {
		return nil, fmt.Errorf("window_minutes must be between 1 and 1440")
	}
	pairs := []kvfile.Pair{
		{Key: "deny", Value: strconv.Itoa(s.MaxAttempts)},
		{Key: "fail_interval", Value: strconv.Itoa(window * 60)},
		{Key: "unlock_time", Value: strconv.Itoa(unlock * 60)},
	}
	if s.IncludeRoot {
		pairs = append(pairs, kvfile.Pair{Key: "even_deny_root"}, kvfile.Pair{Key: "root_unlock_time", Value: strconv.Itoa(unlock * 60)})
	}
	return pairs, nil
}

// Plugin implements security.lockout.
type Plugin struct {
	Host sys.Host
	M    *packages.Manager
}

func New(h sys.Host) *Plugin     { return &Plugin{Host: h, M: packages.NewManager(h)} }
func (p *Plugin) Domain() string { return Domain }

func (p *Plugin) pamFile() string {
	if p.M.Family == "fedora" {
		return systemAuth
	}
	return commonAuth
}

// pamEnabled reports whether pam_faillock is in the auth stack with both
// its preauth and authfail steps.
func (p *Plugin) pamEnabled() bool {
	c, _, _ := sys.ReadFileOr(p.Host.Path(p.pamFile()))
	pre, fail := false, false
	for _, l := range strings.Split(c, "\n") {
		l = strings.TrimSpace(l)
		if strings.HasPrefix(l, "#") || !strings.Contains(l, "pam_faillock.so") {
			continue
		}
		pre = pre || strings.Contains(l, "preauth")
		fail = fail || strings.Contains(l, "authfail")
	}
	return pre && fail
}

func (p *Plugin) supported() *plugin.Result {
	switch p.M.Family {
	case "debian":
		if !p.Host.Has("pam-auth-update") {
			r := plugin.NotSupported("pam-auth-update is not installed")
			return &r
		}
	case "fedora":
		if !p.Host.Has("authselect") {
			r := plugin.NotSupported("authselect is not installed")
			return &r
		}
	default:
		r := plugin.NotSupported("unsupported distribution family")
		return &r
	}
	return nil
}

func (p *Plugin) Check(_ context.Context, raw json.RawMessage) plugin.Result {
	pairs, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if r := p.supported(); r != nil {
		return *r
	}
	cur, _, _ := sys.ReadFileOr(p.Host.Path(confPath))
	if kvfile.Set(cur, kvfile.Equals, pairs) != cur {
		return plugin.Drift("lockout settings in %s differ", confPath)
	}
	if !p.pamEnabled() {
		return plugin.Drift("pam_faillock is not enabled in %s", p.pamFile())
	}
	return plugin.Ok()
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	pairs, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if r := p.supported(); r != nil {
		return *r
	}
	// Settings first, so the module never runs with the old limits.
	cur, _, err := sys.ReadFileOr(p.Host.Path(confPath))
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if err := sys.WriteFileAtomic(p.Host.Path(confPath), []byte(kvfile.Set(cur, kvfile.Equals, pairs)), 0o644); err != nil {
		return plugin.Fail("write %s: %v", confPath, err)
	}
	if !p.pamEnabled() {
		if err := p.enable(ctx); err != nil {
			return plugin.Fail("%v", err)
		}
	}
	return p.Check(ctx, raw)
}

func (p *Plugin) enable(ctx context.Context) error {
	if p.M.Family == "fedora" {
		_, err := p.Host.Run(ctx, nil, "authselect", "enable-feature", "with-faillock")
		if err != nil {
			return fmt.Errorf("authselect enable-feature with-faillock: %w", err)
		}
		return nil
	}
	for name, content := range map[string]string{profileFail: profileFailContent, profileNotify: profileNotifyContent} {
		if err := sys.WriteFileAtomic(p.Host.Path(profileDir+name), []byte(content), 0o644); err != nil {
			return fmt.Errorf("write pam profile: %w", err)
		}
	}
	if _, err := p.Host.Run(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, "pam-auth-update", "--package", "--enable", profileFail, profileNotify); err != nil {
		return fmt.Errorf("pam-auth-update: %w", err)
	}
	return nil
}

func (p *Plugin) StatusItems(context.Context) map[string]any {
	return map[string]any{"accounts.lockout_enabled": p.pamEnabled()}
}

// Remove turns pam_faillock off again and drops the managed settings.
func (p *Plugin) Remove(ctx context.Context) plugin.Result {
	switch p.M.Family {
	case "fedora":
		if p.Host.Has("authselect") {
			if _, err := p.Host.Run(ctx, nil, "authselect", "disable-feature", "with-faillock"); err != nil {
				return plugin.Fail("authselect disable-feature with-faillock: %v", err)
			}
		}
	case "debian":
		_, err := os.Stat(p.Host.Path(profileDir + profileFail))
		if err == nil {
			for _, f := range []string{profileFail, profileNotify} {
				_ = os.Remove(p.Host.Path(profileDir + f))
			}
			if _, err := p.Host.Run(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, "pam-auth-update", "--package"); err != nil {
				return plugin.Fail("pam-auth-update: %v", err)
			}
		}
	}
	if cur, ok, _ := sys.ReadFileOr(p.Host.Path(confPath)); ok {
		_ = sys.WriteFileAtomic(p.Host.Path(confPath), []byte(kvfile.Set(cur, kvfile.Equals, nil)), 0o644)
	}
	return plugin.Ok()
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }

// Schema describes security.lockout for the console and server.
var Schema = catalog.Domain{
	Domain:    Domain,
	Title:     "Login lockout",
	Category:  "Accounts and login",
	Summary:   "Lock an account after repeated failed logins, for the console, desktop, sudo and SSH password logins.",
	Platforms: "All distributions (pam_faillock). Unlock early with: sudo faillock --user NAME --reset",
	OnRetire:  "Removed; failed logins no longer lock accounts.",
	Fields: []catalog.Field{
		{Key: "max_attempts", Type: catalog.Int, Label: "Lock after", Unit: "failed attempts", Min: catalog.I(1), Max: catalog.I(20), Required: true},
		{Key: "window_minutes", Type: catalog.Int, Label: "Count failures within", Unit: "minutes", Min: catalog.I(1), Max: catalog.I(1440), Placeholder: "15"},
		{Key: "unlock_after_minutes", Type: catalog.Int, Label: "Unlock automatically after", Unit: "minutes", Help: "0 means only an admin can unlock.", Min: catalog.I(0), Max: catalog.I(1440), Placeholder: "15"},
		{Key: "include_root", Type: catalog.Bool, Label: "Lock root too", Help: "Make sure you can reach the device another way first."},
	},
	Recommended: map[string]any{"max_attempts": 5, "window_minutes": 15, "unlock_after_minutes": 15},
}
