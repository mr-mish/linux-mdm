// Package usersettings implements the "user.settings" domain: files in
// each user's home folder and GNOME settings in each user's own dconf
// database, for settings that belong to the user rather than the system.
//
// Files are written for every person with a home folder (UID 1000 and
// up, with a login shell), through file descriptors that never follow a
// symbolic link, so a user can't point the agent at a system file. GNOME
// settings go into the user's own database through their desktop
// session, so they apply when the user is logged in, at the latest at
// their next login.
package usersettings

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "user.settings"

// stateFile records what the agent did in home folders, so it can be
// undone. It lives next to custom.settings' record, outside the agent's
// state directory.
const stateFile = "/var/lib/linux-mdm-settings/user-settings.json"

// File is a file in each user's home folder.
type File struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Mode    string `json:"mode,omitempty"`
	// Enforce puts the file back whenever it changes. Otherwise it is
	// only created when missing, as a starting point the user may change.
	Enforce bool `json:"enforce,omitempty"`
}

// DconfKey is a GNOME setting in the user's own database.
type DconfKey struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	// Enforce sets it again at every login if the user changed it.
	// Otherwise it is set once per user.
	Enforce bool `json:"enforce,omitempty"`
}

// Settings for user.settings.
type Settings struct {
	Files []File     `json:"files,omitempty"`
	Dconf []DconfKey `json:"dconf,omitempty"`
}

var (
	relRe   = regexp.MustCompile(`^[^/\x00][^\x00]*$`)
	modeRe  = regexp.MustCompile(`^0?[0-7]{3}$`)
	dconfRe = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+){2,}$`)
)

func parse(raw json.RawMessage) (*Settings, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	if len(s.Files)+len(s.Dconf) == 0 {
		return nil, errors.New("add at least one file or GNOME setting")
	}
	if len(s.Files) > 50 || len(s.Dconf) > 200 {
		return nil, errors.New("at most 50 files and 200 GNOME settings")
	}
	seen := map[string]bool{}
	for i, f := range s.Files {
		what := fmt.Sprintf("files[%d]", i)
		f.Path = strings.TrimPrefix(f.Path, "~/")
		s.Files[i].Path = f.Path
		if !relRe.MatchString(f.Path) || path.Clean(f.Path) != f.Path || f.Path == "." || f.Path == ".." || strings.HasPrefix(f.Path, "../") {
			return nil, fmt.Errorf("%s: %q must be a path inside the home folder, like .config/app/settings.conf", what, f.Path)
		}
		if seen[f.Path] {
			return nil, fmt.Errorf("%s: %s is listed twice", what, f.Path)
		}
		seen[f.Path] = true
		if len(f.Content) > 256<<10 {
			return nil, fmt.Errorf("%s: content must be at most 256 KB", what)
		}
		if f.Mode != "" && !modeRe.MatchString(f.Mode) {
			return nil, fmt.Errorf("%s: mode %q must be octal, like 0644", what, f.Mode)
		}
	}
	keys := map[string]bool{}
	for i, d := range s.Dconf {
		what := fmt.Sprintf("dconf[%d]", i)
		if !dconfRe.MatchString(d.Key) {
			return nil, fmt.Errorf("%s: %q must be a full key path, like /org/gnome/desktop/interface/color-scheme", what, d.Key)
		}
		if strings.TrimSpace(d.Value) == "" || strings.ContainsAny(d.Value, "\n\r") {
			return nil, fmt.Errorf("%s: the value must be one line; text values need quotes, like 'prefer-dark'", what)
		}
		if keys[d.Key] {
			return nil, fmt.Errorf("%s: %s is listed twice", what, d.Key)
		}
		keys[d.Key] = true
	}
	return &s, nil
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }

// account is a person with a home folder.
type account struct {
	Name     string
	UID, GID int
	Home     string
}

// accounts reads /etc/passwd for people: UID 1000 and up, a login shell
// and an existing home folder.
func accounts(h sys.Host) ([]account, error) {
	f, err := os.Open(h.Path("/etc/passwd"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []account
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		p := strings.Split(sc.Text(), ":")
		if len(p) < 7 {
			continue
		}
		uid, err1 := strconv.Atoi(p[2])
		gid, err2 := strconv.Atoi(p[3])
		if err1 != nil || err2 != nil || uid < 1000 || uid >= 60000 {
			continue
		}
		if sh := path.Base(p[6]); sh == "nologin" || sh == "false" || p[6] == "" {
			continue
		}
		if st, err := os.Stat(h.Path(p[5])); err != nil || !st.IsDir() || p[5] == "/" {
			continue
		}
		out = append(out, account{Name: p[0], UID: uid, GID: gid, Home: p[5]})
	}
	return out, sc.Err()
}

// fileRecord is what a home folder file was before the agent wrote it.
type fileRecord struct {
	Existed bool   `json:"existed"`
	Content string `json:"content,omitempty"`
	Mode    uint32 `json:"mode,omitempty"`
	// Wrote is what the agent wrote, so a removal leaves the user's own
	// later edits alone.
	Wrote string `json:"wrote"`
}

type state struct {
	// Files by "user\x00path".
	Files map[string]fileRecord `json:"files"`
	// Dconf: user -> key -> value set.
	Dconf map[string]map[string]string `json:"dconf"`
}

// Plugin implements user.settings.
type Plugin struct{ Host sys.Host }

func New(h sys.Host) *Plugin     { return &Plugin{Host: h} }
func (p *Plugin) Domain() string { return Domain }

func (p *Plugin) load() (*state, error) {
	st := &state{Files: map[string]fileRecord{}, Dconf: map[string]map[string]string{}}
	b, ok, err := sys.ReadFileOr(p.Host.Path(stateFile))
	if err != nil || !ok {
		return st, err
	}
	if err := json.Unmarshal([]byte(b), st); err != nil {
		return nil, fmt.Errorf("read %s: %w", stateFile, err)
	}
	if st.Files == nil {
		st.Files = map[string]fileRecord{}
	}
	if st.Dconf == nil {
		st.Dconf = map[string]map[string]string{}
	}
	return st, nil
}

func (p *Plugin) save(st *state) error {
	if err := os.MkdirAll(p.Host.Path(path.Dir(stateFile)), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return sys.WriteFileAtomic(p.Host.Path(stateFile), b, 0o600)
}

func fileMode(f File) os.FileMode {
	if f.Mode == "" {
		return 0o644
	}
	m, _ := strconv.ParseUint(f.Mode, 8, 32)
	return os.FileMode(m)
}

// inSession reports whether the user has a desktop session bus.
func (p *Plugin) inSession(a account) bool {
	_, err := os.Stat(p.Host.Path(fmt.Sprintf("/run/user/%d/bus", a.UID)))
	return err == nil
}

// dconf runs dconf as the user in their session.
func (p *Plugin) dconf(ctx context.Context, a account, args ...string) (string, error) {
	env := []string{fmt.Sprintf("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%d/bus", a.UID), fmt.Sprintf("XDG_RUNTIME_DIR=/run/user/%d", a.UID), "HOME=" + a.Home}
	out, err := p.Host.Run(ctx, nil, "runuser", append(append([]string{"-u", a.Name, "--", "env"}, env...), append([]string{"dconf"}, args...)...)...)
	return strings.TrimSpace(out), err
}

func (p *Plugin) Check(ctx context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	return p.check(ctx, s)
}

func (p *Plugin) check(ctx context.Context, s *Settings) plugin.Result {
	users, err := accounts(p.Host)
	if err != nil {
		return plugin.Fail("read users: %v", err)
	}
	st, err := p.load()
	if err != nil {
		return plugin.Fail("%v", err)
	}
	want := map[string]bool{}
	for _, a := range users {
		for _, f := range s.Files {
			want[a.Name+"\x00"+f.Path] = true
			got, _, exists, err := readHome(p.Host.Path(a.Home), f.Path)
			if err != nil {
				return plugin.Fail("%s: ~/%s: %v", a.Name, f.Path, err)
			}
			if !exists || (f.Enforce && got != f.Content) {
				return plugin.Drift("%s: ~/%s is missing or changed", a.Name, f.Path)
			}
		}
	}
	for k := range st.Files {
		if !want[k] {
			u, f, _ := strings.Cut(k, "\x00")
			return plugin.Drift("%s: ~/%s is no longer in the profile", u, f)
		}
	}
	waiting := 0
	for _, a := range users {
		for _, d := range s.Dconf {
			done, ok := st.Dconf[a.Name][d.Key]
			if ok && done == d.Value && !d.Enforce {
				continue
			}
			if !p.inSession(a) {
				waiting++
				continue
			}
			if !ok || done != d.Value {
				return plugin.Drift("%s: GNOME setting %s not set yet", a.Name, d.Key)
			}
			if cur, err := p.dconf(ctx, a, "read", d.Key); err == nil && cur != d.Value {
				return plugin.Drift("%s: GNOME setting %s is %s", a.Name, d.Key, cur)
			}
		}
	}
	if waiting > 0 && len(s.Dconf) > 0 {
		return plugin.Result{State: plugin.OK, Reason: fmt.Sprintf("%d GNOME settings wait for their user's next login", waiting)}
	}
	return plugin.Ok()
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	users, err := accounts(p.Host)
	if err != nil {
		return plugin.Fail("read users: %v", err)
	}
	st, err := p.load()
	if err != nil {
		return plugin.Fail("%v", err)
	}
	// Undo files that left the profile first.
	want := map[string]bool{}
	for _, a := range users {
		for _, f := range s.Files {
			want[a.Name+"\x00"+f.Path] = true
		}
	}
	if err := p.restore(st, users, func(k string) bool { return want[k] }); err != nil {
		return plugin.Fail("%v", err)
	}
	var problems []string
	for _, a := range users {
		home := p.Host.Path(a.Home)
		for _, f := range s.Files {
			key := a.Name + "\x00" + f.Path
			got, mode, exists, err := readHome(home, f.Path)
			if err != nil {
				problems = append(problems, fmt.Sprintf("%s: ~/%s: %v", a.Name, f.Path, err))
				continue
			}
			if exists && (!f.Enforce || got == f.Content) {
				continue
			}
			if _, ok := st.Files[key]; !ok {
				rec := fileRecord{Existed: exists, Content: got, Mode: uint32(mode), Wrote: f.Content}
				st.Files[key] = rec
				if err := p.save(st); err != nil {
					return plugin.Fail("%v", err)
				}
			}
			if err := writeHome(home, f.Path, []byte(f.Content), fileMode(f), a.UID, a.GID); err != nil {
				problems = append(problems, fmt.Sprintf("%s: ~/%s: %v", a.Name, f.Path, err))
			}
		}
		for _, d := range s.Dconf {
			done, ok := st.Dconf[a.Name][d.Key]
			if ok && done == d.Value && !d.Enforce {
				continue
			}
			if !p.inSession(a) {
				continue
			}
			if ok && done == d.Value {
				if cur, err := p.dconf(ctx, a, "read", d.Key); err == nil && cur == d.Value {
					continue
				}
			}
			if _, err := p.dconf(ctx, a, "write", d.Key, d.Value); err != nil {
				problems = append(problems, fmt.Sprintf("%s: GNOME setting %s: %v", a.Name, d.Key, err))
				continue
			}
			if st.Dconf[a.Name] == nil {
				st.Dconf[a.Name] = map[string]string{}
			}
			st.Dconf[a.Name][d.Key] = d.Value
		}
	}
	if err := p.save(st); err != nil {
		return plugin.Fail("%v", err)
	}
	if len(problems) > 0 {
		sort.Strings(problems)
		return plugin.Fail("%s", strings.Join(problems, "; "))
	}
	return p.check(ctx, s)
}

// restore undoes recorded files that keep doesn't want: a file the agent
// created is deleted, one it replaced comes back, unless the user changed
// it since.
func (p *Plugin) restore(st *state, users []account, keep func(string) bool) error {
	homes := map[string]account{}
	for _, a := range users {
		homes[a.Name] = a
	}
	keys := make([]string, 0, len(st.Files))
	for k := range st.Files {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if keep(k) {
			continue
		}
		rec := st.Files[k]
		name, rel, _ := strings.Cut(k, "\x00")
		if a, ok := homes[name]; ok {
			home := p.Host.Path(a.Home)
			if cur, _, exists, err := readHome(home, rel); err == nil && exists && cur == rec.Wrote {
				if rec.Existed {
					_ = writeHome(home, rel, []byte(rec.Content), os.FileMode(rec.Mode), a.UID, a.GID)
				} else {
					_ = removeHome(home, rel)
				}
			}
		}
		delete(st.Files, k)
	}
	return p.save(st)
}

func (p *Plugin) StatusItems(context.Context) map[string]any { return nil }

// Remove takes the files out of home folders again (unless their users
// changed them). GNOME settings stay: they are the users' own settings now.
func (p *Plugin) Remove(context.Context) plugin.Result {
	users, err := accounts(p.Host)
	if err != nil {
		return plugin.Fail("read users: %v", err)
	}
	st, err := p.load()
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if err := p.restore(st, users, func(string) bool { return false }); err != nil {
		return plugin.Fail("%v", err)
	}
	st.Dconf = map[string]map[string]string{}
	if err := p.save(st); err != nil {
		return plugin.Fail("%v", err)
	}
	return plugin.Ok()
}

// Schema describes user.settings for the console and server.
var Schema = catalog.Domain{
	Domain:    Domain,
	Title:     "User settings",
	Category:  "Custom",
	Summary:   "Files in every user's home folder and GNOME settings in each user's own settings, which users may change unless enforced.",
	Platforms: "All distributions for files; GNOME settings where GNOME is installed. Applies to people with a home folder (UID 1000 and up).",
	OnRetire:  "Files the agent created or replaced go back, unless the user changed them since. GNOME settings stay as the user's own.",
	Fields: []catalog.Field{
		{Key: "dconf", Type: catalog.Rows, Label: "GNOME settings", Max: catalog.I(200),
			Help: "Set in each user's own settings when they log in. Without Enforce they are set once and the user may change them.",
			Fields: []catalog.Field{
				{Key: "key", Type: catalog.String, Label: "Key", Required: true, Placeholder: "/org/gnome/desktop/interface/color-scheme", Pattern: `(/[A-Za-z0-9_.-]+){2,}`, PatternHelp: "a full key path starting with /"},
				{Key: "value", Type: catalog.String, Label: "Value", Required: true, Placeholder: "'prefer-dark'"},
				{Key: "enforce", Type: catalog.Bool, Label: "Set it again at every login"},
			}},
		{Key: "files", Type: catalog.Rows, Label: "Files in home folders", Max: catalog.I(50),
			Help: "Written into every user's home folder, owned by the user. Without Enforce a file is only created when missing.",
			Fields: []catalog.Field{
				{Key: "path", Type: catalog.String, Label: "Path in the home folder", Required: true, Placeholder: ".config/autostart/company-chat.desktop", Pattern: `[^/].*`, PatternHelp: "a path inside the home folder, without a leading /"},
				{Key: "content", Type: catalog.Text, Label: "Content"},
				{Key: "mode", Type: catalog.String, Label: "Permissions", Placeholder: "0644", Pattern: `0?[0-7]{3}`, PatternHelp: "octal, like 0644"},
				{Key: "enforce", Type: catalog.Bool, Label: "Put it back whenever it changes"},
			}},
	},
	Recommended: map[string]any{
		"dconf": []any{map[string]any{"key": "/org/gnome/desktop/interface/clock-show-weekday", "value": "true"}},
	},
}
