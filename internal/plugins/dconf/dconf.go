// Package dconf holds the shared mechanics for GNOME plugins: system dconf
// databases with key files and locks, so users can't change the settings.
package dconf

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

// Header starts every file the agent writes.
const Header = "# Managed by linux-mdm. Do not edit; changes are reverted.\n"

// GNOME reports whether GNOME Shell is installed.
func GNOME(h sys.Host) bool {
	if h.Has("gnome-shell") {
		return true
	}
	_, err := os.Stat(h.Path("/usr/bin/gnome-shell"))
	return err == nil
}

// Supported returns a result when GNOME settings can't be managed.
func Supported(h sys.Host) *plugin.Result {
	if !GNOME(h) {
		r := plugin.NotSupported("GNOME is not installed")
		return &r
	}
	if !h.Has("dconf") {
		r := plugin.NotSupported("dconf is not installed")
		return &r
	}
	return nil
}

// Profile is a dconf profile (/etc/dconf/profile/NAME) and the lines it
// must start with.
type Profile struct {
	Name  string
	Lines []string
}

// User is the profile for user sessions; its system database is "local".
var User = Profile{Name: "user", Lines: []string{"user-db:user", "system-db:local"}}

// GDM is the profile for the login screen; its system database is "gdm".
var GDM = Profile{Name: "gdm", Lines: []string{"user-db:user", "system-db:gdm", "file-db:/usr/share/gdm/greeter-dconf-defaults"}}

func (p Profile) path() string { return "/etc/dconf/profile/" + p.Name }

func (p Profile) ok(content string) bool {
	lines := strings.Fields(content)
	if len(lines) == 0 || lines[0] != p.Lines[0] {
		return false
	}
	for _, want := range p.Lines[1:2] {
		found := false
		for _, l := range lines {
			found = found || l == want
		}
		if !found {
			return false
		}
	}
	return true
}

func (p Profile) ensure(h sys.Host) error {
	path := h.Path(p.path())
	cur, exists, err := sys.ReadFileOr(path)
	if err != nil {
		return err
	}
	if p.ok(cur) {
		return nil
	}
	out := strings.Join(p.Lines, "\n") + "\n"
	if exists {
		for _, l := range strings.Split(cur, "\n") {
			l = strings.TrimSpace(l)
			if l == "" || strings.HasPrefix(l, "#") {
				continue
			}
			dup := false
			for _, w := range p.Lines {
				dup = dup || l == w
			}
			if !dup {
				out += l + "\n"
			}
		}
	}
	return sys.WriteFileAtomic(path, []byte(out), 0o644)
}

// Files are dconf key files and lock files, by absolute path.
type Files map[string]string

func (f Files) paths() []string {
	ps := make([]string, 0, len(f))
	for p := range f {
		ps = append(ps, p)
	}
	sort.Strings(ps)
	return ps
}

func mtime(path string) (int64, bool) {
	st, err := os.Stat(path)
	if err != nil {
		return 0, false
	}
	return st.ModTime().UnixNano(), true
}

// dbFile is the compiled database for a key file under /etc/dconf/db/X.d/.
func dbFile(p string) string {
	dir := filepath.Dir(p)
	if filepath.Base(dir) == "locks" {
		dir = filepath.Dir(dir)
	}
	return strings.TrimSuffix(dir, ".d")
}

// Check reports drift if the profile, files or compiled database differ.
func Check(h sys.Host, prof Profile, files Files, what string) plugin.Result {
	cur, _, err := sys.ReadFileOr(h.Path(prof.path()))
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if !prof.ok(cur) {
		return plugin.Drift("dconf %s profile does not include the system database", prof.Name)
	}
	for _, p := range files.paths() {
		if got, _, _ := sys.ReadFileOr(h.Path(p)); got != files[p] {
			return plugin.Drift("%s differ (%s)", what, p)
		}
	}
	for _, p := range files.paths() {
		db, ok := mtime(h.Path(dbFile(p)))
		f, _ := mtime(h.Path(p))
		if !ok || db < f {
			return plugin.Drift("dconf database is out of date")
		}
	}
	return plugin.Ok()
}

// Write writes the profile and files and rebuilds the databases.
func Write(ctx context.Context, h sys.Host, prof Profile, files Files) error {
	if err := prof.ensure(h); err != nil {
		return fmt.Errorf("write dconf profile: %w", err)
	}
	for _, p := range files.paths() {
		if err := sys.WriteFileAtomic(h.Path(p), []byte(files[p]), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", p, err)
		}
	}
	if _, err := h.Run(ctx, nil, "dconf", "update"); err != nil {
		return fmt.Errorf("dconf update: %w", err)
	}
	return nil
}

// Remove deletes files and rebuilds the databases if anything was removed.
func Remove(ctx context.Context, h sys.Host, paths ...string) error {
	removed := false
	for _, p := range paths {
		err := os.Remove(h.Path(p))
		if err == nil {
			removed = true
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
	}
	if removed && h.Has("dconf") {
		if _, err := h.Run(ctx, nil, "dconf", "update"); err != nil {
			return fmt.Errorf("dconf update: %w", err)
		}
	}
	return nil
}

// String quotes s as a GVariant string.
func String(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `'`, `\'`, "\n", `\n`, "\t", `\t`)
	return "'" + r.Replace(s) + "'"
}

// Keyfile renders groups of key=value pairs (values already GVariant).
func Keyfile(groups map[string][][2]string) string {
	names := make([]string, 0, len(groups))
	for g := range groups {
		names = append(names, g)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString(Header)
	for _, g := range names {
		fmt.Fprintf(&b, "\n[%s]\n", g)
		for _, kv := range groups[g] {
			fmt.Fprintf(&b, "%s=%s\n", kv[0], kv[1])
		}
	}
	return b.String()
}

// Locks renders a lock file for every key in groups.
func Locks(groups map[string][][2]string) string {
	var keys []string
	for g, kvs := range groups {
		for _, kv := range kvs {
			keys = append(keys, "/"+g+"/"+kv[0])
		}
	}
	sort.Strings(keys)
	return Header + strings.Join(keys, "\n") + "\n"
}
