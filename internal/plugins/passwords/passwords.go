// Package passwords implements the "security.passwords" domain: password
// quality through pam_pwquality (/etc/security/pwquality.conf) and
// password expiry through /etc/login.defs and, optionally, chage for
// existing accounts.
package passwords

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/plugins/kvfile"
	"github.com/mr-mish/linux-mdm/internal/plugins/packages"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "security.passwords"

const (
	pwqualityPath = "/etc/security/pwquality.conf"
	loginDefsPath = "/etc/login.defs"
	shadowPath    = "/etc/shadow"
	passwdPath    = "/etc/passwd"
)

// Settings for security.passwords. Unset fields are left to the distro.
type Settings struct {
	MinLength           *int  `json:"min_length,omitempty"`
	MinCharacterClasses *int  `json:"min_character_classes,omitempty"`
	RequireDigit        bool  `json:"require_digit,omitempty"`
	RequireUppercase    bool  `json:"require_uppercase,omitempty"`
	RequireLowercase    bool  `json:"require_lowercase,omitempty"`
	RequireSymbol       bool  `json:"require_symbol,omitempty"`
	MaxRepeat           *int  `json:"max_repeated_characters,omitempty"`
	RejectUsername      *bool `json:"reject_username,omitempty"`
	DictionaryCheck     *bool `json:"dictionary_check,omitempty"`
	EnforceForRoot      bool  `json:"enforce_for_root,omitempty"`
	MaxAgeDays          *int  `json:"max_age_days,omitempty"`
	MinAgeDays          *int  `json:"min_age_days,omitempty"`
	WarnDays            *int  `json:"warn_days,omitempty"`
	ApplyToExisting     bool  `json:"apply_to_existing_users,omitempty"`
}

type parsed struct {
	quality []kvfile.Pair
	aging   []kvfile.Pair
	s       Settings
}

func between(name string, v *int, lo, hi int) error {
	if v != nil && (*v < lo || *v > hi) {
		return fmt.Errorf("%s must be between %d and %d", name, lo, hi)
	}
	return nil
}

func b01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func parse(raw json.RawMessage) (*parsed, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	for _, c := range []struct {
		n      string
		v      *int
		lo, hi int
	}{{"min_length", s.MinLength, 6, 128}, {"min_character_classes", s.MinCharacterClasses, 0, 4}, {"max_repeated_characters", s.MaxRepeat, 0, 20},
		{"max_age_days", s.MaxAgeDays, 1, 99999}, {"min_age_days", s.MinAgeDays, 0, 365}, {"warn_days", s.WarnDays, 0, 90}} {
		if err := between(c.n, c.v, c.lo, c.hi); err != nil {
			return nil, err
		}
	}
	if s.MaxAgeDays != nil && s.MinAgeDays != nil && *s.MinAgeDays > *s.MaxAgeDays {
		return nil, fmt.Errorf("min_age_days can't be more than max_age_days")
	}
	if s.ApplyToExisting && s.MaxAgeDays == nil && s.MinAgeDays == nil && s.WarnDays == nil {
		return nil, fmt.Errorf("apply_to_existing_users needs max_age_days, min_age_days or warn_days")
	}
	p := &parsed{s: s}
	q := func(k, v string) { p.quality = append(p.quality, kvfile.Pair{Key: k, Value: v}) }
	if s.MinLength != nil {
		q("minlen", strconv.Itoa(*s.MinLength))
	}
	if s.MinCharacterClasses != nil {
		q("minclass", strconv.Itoa(*s.MinCharacterClasses))
	}
	for _, c := range []struct {
		on bool
		k  string
	}{{s.RequireDigit, "dcredit"}, {s.RequireUppercase, "ucredit"}, {s.RequireLowercase, "lcredit"}, {s.RequireSymbol, "ocredit"}} {
		if c.on {
			q(c.k, "-1")
		}
	}
	if s.MaxRepeat != nil {
		q("maxrepeat", strconv.Itoa(*s.MaxRepeat))
	}
	if s.RejectUsername != nil {
		q("usercheck", b01(*s.RejectUsername))
	}
	if s.DictionaryCheck != nil {
		q("dictcheck", b01(*s.DictionaryCheck))
	}
	if s.EnforceForRoot {
		q("enforce_for_root", "")
	}
	a := func(k string, v *int) {
		if v != nil {
			p.aging = append(p.aging, kvfile.Pair{Key: k, Value: strconv.Itoa(*v)})
		}
	}
	a("PASS_MAX_DAYS", s.MaxAgeDays)
	a("PASS_MIN_DAYS", s.MinAgeDays)
	a("PASS_WARN_AGE", s.WarnDays)
	if len(p.quality) == 0 && len(p.aging) == 0 {
		return nil, fmt.Errorf("no password settings given")
	}
	return p, nil
}

// Plugin implements security.passwords.
type Plugin struct {
	Host sys.Host
	M    *packages.Manager
}

func New(h sys.Host) *Plugin     { return &Plugin{Host: h, M: packages.NewManager(h)} }
func (p *Plugin) Domain() string { return Domain }

// pamFile is where pam_pwquality must appear.
func (p *Plugin) pamFile() string {
	if p.M.Family == "fedora" {
		return "/etc/pam.d/system-auth"
	}
	return "/etc/pam.d/common-password"
}

// dictionaries are where cracklib keeps its word list (Debian, Fedora).
var dictionaries = []string{"/var/cache/cracklib/cracklib_dict.pwd", "/usr/share/cracklib/pw_dict.pwd"}

// needsDictionary reports whether pwquality will look words up: dictcheck
// is on unless set to 0. Without the word list every password change
// fails, so the plugin installs it.
func needsDictionary(pp *parsed) bool {
	return pp.s.DictionaryCheck == nil || *pp.s.DictionaryCheck
}

func (p *Plugin) hasDictionary() bool {
	for _, d := range dictionaries {
		if _, ok, _ := sys.ReadFileOr(p.Host.Path(d)); ok {
			return true
		}
	}
	return false
}

func (p *Plugin) dictionaryPackage() string {
	if p.M.Family == "fedora" {
		return "cracklib-dicts"
	}
	return "cracklib-runtime"
}

func (p *Plugin) pamEnabled() bool {
	c, _, _ := sys.ReadFileOr(p.Host.Path(p.pamFile()))
	for _, l := range strings.Split(c, "\n") {
		l = strings.TrimSpace(l)
		if !strings.HasPrefix(l, "#") && strings.Contains(l, "pam_pwquality.so") {
			return true
		}
	}
	return false
}

type account struct {
	name               string
	min, max, warn     string
	hasPassword, human bool
}

// accounts returns local accounts with a password, from /etc/shadow, that
// are regular users (UID_MIN..UID_MAX) or root.
func (p *Plugin) accounts() ([]account, error) {
	shadow, ok, err := sys.ReadFileOr(p.Host.Path(shadowPath))
	if err != nil || !ok {
		return nil, fmt.Errorf("read %s: %v", shadowPath, err)
	}
	passwd, _, _ := sys.ReadFileOr(p.Host.Path(passwdPath))
	defs, _, _ := sys.ReadFileOr(p.Host.Path(loginDefsPath))
	uidMin, uidMax := 1000, 60000
	if v, ok := kvfile.Get(defs, "UID_MIN"); ok {
		uidMin, _ = strconv.Atoi(v)
	}
	if v, ok := kvfile.Get(defs, "UID_MAX"); ok {
		uidMax, _ = strconv.Atoi(v)
	}
	uids := map[string]int{}
	for _, l := range strings.Split(passwd, "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 3 {
			uids[f[0]], _ = strconv.Atoi(f[2])
		}
	}
	var out []account
	for _, l := range strings.Split(shadow, "\n") {
		f := strings.Split(l, ":")
		if len(f) < 6 {
			continue
		}
		uid, known := uids[f[0]]
		hash := strings.TrimPrefix(f[1], "!")
		out = append(out, account{
			name: f[0], min: f[3], max: f[4], warn: f[5],
			hasPassword: hash != "" && hash != "*" && !strings.HasPrefix(hash, "*"),
			human:       known && uid >= uidMin && uid <= uidMax,
		})
	}
	return out, nil
}

// agingTargets returns accounts whose expiry differs from the policy.
func (p *Plugin) agingTargets(pp *parsed) ([]account, error) {
	accts, err := p.accounts()
	if err != nil {
		return nil, err
	}
	var out []account
	for _, a := range accts {
		if !a.human || !a.hasPassword {
			continue
		}
		s := pp.s
		if s.MaxAgeDays != nil && a.max != strconv.Itoa(*s.MaxAgeDays) ||
			s.MinAgeDays != nil && a.min != strconv.Itoa(*s.MinAgeDays) ||
			s.WarnDays != nil && a.warn != strconv.Itoa(*s.WarnDays) {
			out = append(out, a)
		}
	}
	return out, nil
}

func (p *Plugin) Check(_ context.Context, raw json.RawMessage) plugin.Result {
	pp, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if len(pp.quality) > 0 {
		cur, ok, _ := sys.ReadFileOr(p.Host.Path(pwqualityPath))
		if !ok {
			return plugin.Drift("password quality checks are not installed (%s missing)", pwqualityPath)
		}
		if kvfile.Set(cur, kvfile.Equals, pp.quality) != cur {
			return plugin.Drift("password quality settings differ")
		}
		if !p.pamEnabled() {
			return plugin.Drift("pam_pwquality is not enabled in %s", p.pamFile())
		}
		if needsDictionary(pp) && !p.hasDictionary() {
			return plugin.Drift("the password dictionary is missing, so password changes would fail (install %s)", p.dictionaryPackage())
		}
	}
	if len(pp.aging) > 0 {
		cur, _, _ := sys.ReadFileOr(p.Host.Path(loginDefsPath))
		if kvfile.Set(cur, kvfile.Space, pp.aging) != cur {
			return plugin.Drift("password expiry settings in %s differ", loginDefsPath)
		}
		if pp.s.ApplyToExisting {
			ts, err := p.agingTargets(pp)
			if err != nil {
				return plugin.Fail("%v", err)
			}
			if len(ts) > 0 {
				names := make([]string, len(ts))
				for i, a := range ts {
					names[i] = a.name
				}
				return plugin.Drift("password expiry differs for %s", strings.Join(names, ", "))
			}
		}
	}
	return plugin.Ok()
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	pp, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if len(pp.quality) > 0 {
		if _, ok, _ := sys.ReadFileOr(p.Host.Path(pwqualityPath)); !ok || !p.pamEnabled() {
			if err := p.installPwquality(ctx); err != nil {
				return plugin.Fail("%v", err)
			}
		}
		if needsDictionary(pp) && !p.hasDictionary() {
			if err := p.M.Install(ctx, p.dictionaryPackage()); err != nil {
				return plugin.Fail("install %s: %v", p.dictionaryPackage(), err)
			}
		}
		cur, _, err := sys.ReadFileOr(p.Host.Path(pwqualityPath))
		if err != nil {
			return plugin.Fail("%v", err)
		}
		if err := sys.WriteFileAtomic(p.Host.Path(pwqualityPath), []byte(kvfile.Set(cur, kvfile.Equals, pp.quality)), 0o644); err != nil {
			return plugin.Fail("write %s: %v", pwqualityPath, err)
		}
	}
	if len(pp.aging) > 0 {
		cur, ok, err := sys.ReadFileOr(p.Host.Path(loginDefsPath))
		if err != nil || !ok {
			return plugin.Fail("read %s: %v", loginDefsPath, err)
		}
		if err := sys.WriteFileAtomic(p.Host.Path(loginDefsPath), []byte(kvfile.Set(cur, kvfile.Space, pp.aging)), 0o644); err != nil {
			return plugin.Fail("write %s: %v", loginDefsPath, err)
		}
		if pp.s.ApplyToExisting {
			ts, err := p.agingTargets(pp)
			if err != nil {
				return plugin.Fail("%v", err)
			}
			for _, a := range ts {
				args := []string{}
				if pp.s.MaxAgeDays != nil {
					args = append(args, "-M", strconv.Itoa(*pp.s.MaxAgeDays))
				}
				if pp.s.MinAgeDays != nil {
					args = append(args, "-m", strconv.Itoa(*pp.s.MinAgeDays))
				}
				if pp.s.WarnDays != nil {
					args = append(args, "-W", strconv.Itoa(*pp.s.WarnDays))
				}
				if _, err := p.Host.Run(ctx, nil, "chage", append(args, a.name)...); err != nil {
					return plugin.Fail("chage %s: %v", a.name, err)
				}
			}
		}
	}
	return p.Check(ctx, raw)
}

// installPwquality installs pam_pwquality. On Debian-family systems the
// package enables itself in common-password through pam-auth-update.
func (p *Plugin) installPwquality(ctx context.Context) error {
	switch p.M.Family {
	case "debian":
		if err := p.M.Supported(); err != nil {
			return err
		}
		if err := p.M.Install(ctx, "libpam-pwquality"); err != nil {
			return fmt.Errorf("install libpam-pwquality: %w", err)
		}
		if !p.pamEnabled() && p.Host.Has("pam-auth-update") {
			if _, err := p.Host.Run(ctx, []string{"DEBIAN_FRONTEND=noninteractive"}, "pam-auth-update", "--enable", "pwquality"); err != nil {
				return fmt.Errorf("pam-auth-update: %w", err)
			}
		}
	case "fedora":
		if err := p.M.Install(ctx, "libpwquality"); err != nil {
			return fmt.Errorf("install libpwquality: %w", err)
		}
		if !p.pamEnabled() {
			return fmt.Errorf("pam_pwquality is not in %s; select an authselect profile that includes it (authselect select local)", p.pamFile())
		}
	default:
		return fmt.Errorf("unsupported distribution family")
	}
	return nil
}

func (p *Plugin) StatusItems(context.Context) map[string]any {
	items := map[string]any{"accounts.password_quality_enabled": p.pamEnabled()}
	defs, _, _ := sys.ReadFileOr(p.Host.Path(loginDefsPath))
	if v, ok := kvfile.Get(defs, "PASS_MAX_DAYS"); ok {
		if n, err := strconv.Atoi(v); err == nil {
			items["accounts.password_max_days"] = n
		}
	}
	return items
}

// Remove drops the managed quality settings. Expiry stays, since
// accounts already carry their own dates.
func (p *Plugin) Remove(context.Context) plugin.Result {
	cur, ok, err := sys.ReadFileOr(p.Host.Path(pwqualityPath))
	if err != nil || !ok {
		return plugin.Ok()
	}
	if err := sys.WriteFileAtomic(p.Host.Path(pwqualityPath), []byte(kvfile.Set(cur, kvfile.Equals, nil)), 0o644); err != nil {
		return plugin.Fail("write %s: %v", pwqualityPath, err)
	}
	return plugin.Ok()
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }

// Schema describes security.passwords for the console and server.
var Schema = catalog.Domain{
	Domain:    Domain,
	Title:     "Password policy",
	Category:  "Accounts and login",
	Summary:   "Require strong local passwords and make them expire.",
	Platforms: "All distributions. Installs pam_pwquality if it's missing.",
	OnRetire:  "Quality rules are removed; expiry dates already set on accounts stay.",
	Fields: []catalog.Field{
		{Key: "min_length", Type: catalog.Int, Label: "Minimum length", Unit: "characters", Min: catalog.I(6), Max: catalog.I(128)},
		{Key: "min_character_classes", Type: catalog.Int, Label: "Character types required", Help: "How many of: digits, uppercase, lowercase, symbols.", Min: catalog.I(0), Max: catalog.I(4)},
		{Key: "require_digit", Type: catalog.Bool, Label: "Require a digit"},
		{Key: "require_uppercase", Type: catalog.Bool, Label: "Require an uppercase letter"},
		{Key: "require_lowercase", Type: catalog.Bool, Label: "Require a lowercase letter"},
		{Key: "require_symbol", Type: catalog.Bool, Label: "Require a symbol"},
		{Key: "max_repeated_characters", Type: catalog.Int, Label: "Most identical characters in a row", Help: "0 means no limit.", Min: catalog.I(0), Max: catalog.I(20)},
		{Key: "reject_username", Type: catalog.Bool, Tristate: true, Label: "Reject passwords that contain the user name"},
		{Key: "dictionary_check", Type: catalog.Bool, Tristate: true, Label: "Reject dictionary words"},
		{Key: "enforce_for_root", Type: catalog.Bool, Label: "Apply the rules to root too"},
		{Key: "max_age_days", Type: catalog.Int, Label: "Passwords expire after", Unit: "days", Min: catalog.I(1), Max: catalog.I(99999)},
		{Key: "min_age_days", Type: catalog.Int, Label: "Minimum days between changes", Unit: "days", Min: catalog.I(0), Max: catalog.I(365)},
		{Key: "warn_days", Type: catalog.Int, Label: "Warn before expiry", Unit: "days", Min: catalog.I(0), Max: catalog.I(90)},
		{Key: "apply_to_existing_users", Type: catalog.Bool, Label: "Apply expiry to existing users", Help: "Otherwise expiry applies to accounts created from now on."},
	},
	Recommended: map[string]any{
		"min_length": 12, "min_character_classes": 3, "reject_username": true, "dictionary_check": true,
		"max_age_days": 365, "warn_days": 14,
	},
}
