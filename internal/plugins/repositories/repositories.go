// Package repositories implements the "software.repositories" domain: the
// package repositories a device installs software from. It writes APT
// sources (deb822 .sources files) on Ubuntu, Debian and Raspberry Pi OS
// and .repo files on Fedora and RHEL, with their signing keys. It can
// remove chosen repository files, or replace the device's whole list so
// that only the profile's repositories are left.
//
// Everything it overwrites or takes away is recorded first, so removing
// the profile (or retiring the device) puts the device's original list
// back.
package repositories

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/osinfo"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "software.repositories"

const (
	aptList     = "/etc/apt/sources.list"
	aptDir      = "/etc/apt/sources.list.d"
	aptKeyDir   = "/etc/apt/keyrings"
	dnfDir      = "/etc/yum.repos.d"
	rpmKeyDir   = "/etc/pki/rpm-gpg"
	prefix      = "linux-mdm-"
	rpmKeyStem  = "RPM-GPG-KEY-linux-mdm-"
	recordFile  = "/var/lib/linux-mdm-settings/repositories.json"
	header      = "# Managed by linux-mdm. Do not edit; changes are reverted.\n"
	maxOriginal = 1 << 20
)

// AptRepo is one APT repository.
type AptRepo struct {
	Name          string `json:"name"`
	URL           string `json:"url"`
	Suites        string `json:"suites"`
	Components    string `json:"components,omitempty"`
	Architectures string `json:"architectures,omitempty"`
	Key           string `json:"key,omitempty"`
	SignedBy      string `json:"signed_by,omitempty"`
	Source        bool   `json:"source,omitempty"`
	Enabled       *bool  `json:"enabled,omitempty"`
}

// DnfRepo is one dnf/yum repository.
type DnfRepo struct {
	ID         string            `json:"id"`
	Name       string            `json:"name,omitempty"`
	BaseURL    string            `json:"baseurl,omitempty"`
	Metalink   string            `json:"metalink,omitempty"`
	Mirrorlist string            `json:"mirrorlist,omitempty"`
	GPGCheck   *bool             `json:"gpgcheck,omitempty"`
	Key        string            `json:"key,omitempty"`
	KeyURL     string            `json:"gpgkey_url,omitempty"`
	Enabled    *bool             `json:"enabled,omitempty"`
	Options    map[string]any    `json:"options,omitempty"`
}

// Settings for software.repositories.
type Settings struct {
	// Replace takes away every repository the profile doesn't list, for
	// each distro family the profile lists repositories for.
	Replace bool      `json:"replace_existing,omitempty"`
	Apt     []AptRepo `json:"apt,omitempty"`
	Dnf     []DnfRepo `json:"dnf,omitempty"`
	// Remove lists existing repository files to take away (file names in
	// /etc/apt/sources.list.d or /etc/yum.repos.d; * matches anything).
	Remove []string `json:"remove,omitempty"`
}

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	dnfIDRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$`)
	urlRe     = regexp.MustCompile(`^((https?|ftp)://|file:/|mirror(\+[a-z]+)?://|mirror\+file:/|cdrom:)\S+$`)
	keyURLRe  = regexp.MustCompile(`^((https?|ftp)://|file:///)\S+$`)
	wordsRe   = regexp.MustCompile(`^[A-Za-z0-9{}$/._~+-]+( [A-Za-z0-9{}$/._~+-]+)*$`)
	pathRe    = regexp.MustCompile(`^/[^\s]+$`)
	optKeyRe  = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	removeRe  = regexp.MustCompile(`^[A-Za-z0-9._*+-]+$`)
	reserved  = []string{"name", "baseurl", "metalink", "mirrorlist", "gpgcheck", "gpgkey", "enabled"}
	keyHeader = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
)

func parse(raw json.RawMessage) (*Settings, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	if s.Replace && len(s.Apt) == 0 && len(s.Dnf) == 0 {
		return nil, fmt.Errorf("replace_existing needs at least one repository, or devices would have none")
	}
	if s.Replace && len(s.Remove) > 0 {
		return nil, fmt.Errorf("remove is not needed with replace_existing: every repository the profile doesn't list is removed")
	}
	seen := map[string]bool{}
	for i, r := range s.Apt {
		at := fmt.Sprintf("apt[%d]", i)
		if !nameRe.MatchString(r.Name) {
			return nil, fmt.Errorf("%s.name %q must be lower-case letters, digits, '.', '_' or '-'", at, r.Name)
		}
		if seen[r.Name] {
			return nil, fmt.Errorf("apt: %q appears twice", r.Name)
		}
		seen[r.Name] = true
		for _, u := range strings.Fields(r.URL) {
			if !urlRe.MatchString(u) {
				return nil, fmt.Errorf("%s.url %q is not a repository URL", at, u)
			}
		}
		if strings.TrimSpace(r.URL) == "" {
			return nil, fmt.Errorf("%s.url is required", at)
		}
		if !wordsRe.MatchString(r.Suites) {
			return nil, fmt.Errorf("%s.suites is required: suite names separated by spaces, like {codename} {codename}-updates", at)
		}
		flat := strings.HasSuffix(r.Suites, "/")
		switch {
		case flat && r.Components != "":
			return nil, fmt.Errorf("%s: a suite ending in / is a flat repository and has no components", at)
		case !flat && !wordsRe.MatchString(r.Components):
			return nil, fmt.Errorf("%s.components is required: names separated by spaces, like main", at)
		}
		if r.Architectures != "" && !wordsRe.MatchString(r.Architectures) {
			return nil, fmt.Errorf("%s.architectures must be names separated by spaces, like amd64 arm64", at)
		}
		if err := checkKey(at, r.Key); err != nil {
			return nil, err
		}
		if r.SignedBy != "" && !pathRe.MatchString(r.SignedBy) {
			return nil, fmt.Errorf("%s.signed_by must be a full path to a keyring on the device", at)
		}
		if r.Key != "" && r.SignedBy != "" {
			return nil, fmt.Errorf("%s: give a key or signed_by, not both", at)
		}
	}
	seen = map[string]bool{}
	for i, r := range s.Dnf {
		at := fmt.Sprintf("dnf[%d]", i)
		if !dnfIDRe.MatchString(r.ID) {
			return nil, fmt.Errorf("%s.id %q must be letters, digits, '.', '_', ':' or '-'", at, r.ID)
		}
		if seen[strings.ToLower(r.ID)] {
			return nil, fmt.Errorf("dnf: %q appears twice", r.ID)
		}
		seen[strings.ToLower(r.ID)] = true
		if r.BaseURL == "" && r.Metalink == "" && r.Mirrorlist == "" {
			return nil, fmt.Errorf("%s needs a baseurl, metalink or mirrorlist", at)
		}
		for _, u := range []string{r.BaseURL, r.Metalink, r.Mirrorlist} {
			for _, f := range strings.Fields(u) {
				if !urlRe.MatchString(f) {
					return nil, fmt.Errorf("%s: %q is not a repository URL", at, f)
				}
			}
		}
		if strings.ContainsAny(r.Name, "\n\r") {
			return nil, fmt.Errorf("%s.name must be a single line", at)
		}
		if err := checkKey(at, r.Key); err != nil {
			return nil, err
		}
		if r.KeyURL != "" && !keyURLRe.MatchString(r.KeyURL) {
			return nil, fmt.Errorf("%s.gpgkey_url must start with https://, http:// or file:///", at)
		}
		if r.Key != "" && r.KeyURL != "" {
			return nil, fmt.Errorf("%s: give a key or gpgkey_url, not both", at)
		}
		if on(r.GPGCheck) && r.Key == "" && r.KeyURL == "" {
			return nil, fmt.Errorf("%s: signature checks are on, so it needs a key or gpgkey_url (or set gpgcheck to false)", at)
		}
		for k, v := range r.Options {
			if !optKeyRe.MatchString(k) || slices.Contains(reserved, k) {
				return nil, fmt.Errorf("%s.options: %q can't be set here", at, k)
			}
			switch v.(type) {
			case string, float64:
			default:
				return nil, fmt.Errorf("%s.options.%s must be text or a number", at, k)
			}
			if strings.ContainsAny(fmt.Sprint(v), "\n\r") {
				return nil, fmt.Errorf("%s.options.%s must be a single line", at, k)
			}
		}
	}
	for _, r := range s.Remove {
		if !removeRe.MatchString(r) || r == "*" || strings.HasPrefix(r, prefix) {
			return nil, fmt.Errorf("remove: %q must be a file name like google-chrome.list or docker-ce.repo (use replace_existing to remove everything)", r)
		}
		if _, err := path.Match(r, ""); err != nil {
			return nil, fmt.Errorf("remove: %q: %v", r, err)
		}
	}
	return &s, nil
}

func checkKey(at, key string) error {
	if key != "" && !strings.Contains(key, keyHeader) {
		return fmt.Errorf("%s.key must be an ASCII-armored public key (%s ...)", at, keyHeader)
	}
	return nil
}

func on(b *bool) bool { return b == nil || *b }

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }

// Plugin implements software.repositories.
type Plugin struct{ Host sys.Host }

func New(h sys.Host) *Plugin     { return &Plugin{Host: h} }
func (p *Plugin) Domain() string { return Domain }

func (p *Plugin) release() map[string]string {
	return osinfo.ReadOSReleaseAt(p.Host.Path("/etc/os-release"))
}

// family describes where one distro family keeps its repositories.
type family struct {
	name    string
	dir     string   // repository files
	exts    []string // repository file extensions the package manager reads
	keyDir  string
	list    string // the single main list replace_existing empties, or ""
	refresh []string
	env     []string
}

func (p *Plugin) family() (*family, error) {
	switch osinfo.Family(p.release()) {
	case "debian":
		if !p.Host.Has("apt-get") {
			return nil, fmt.Errorf("apt not found")
		}
		return &family{name: "debian", dir: aptDir, exts: []string{".list", ".sources"}, keyDir: aptKeyDir, list: aptList,
			refresh: []string{"apt-get", "update", "-q"}, env: []string{"DEBIAN_FRONTEND=noninteractive"}}, nil
	case "fedora":
		if !p.Host.Has("dnf") {
			return nil, fmt.Errorf("dnf not found")
		}
		return &family{name: "fedora", dir: dnfDir, exts: []string{".repo"}, keyDir: rpmKeyDir,
			refresh: []string{"dnf", "makecache", "-q"}}, nil
	}
	return nil, fmt.Errorf("unsupported distribution family")
}

// desired returns the files the settings want, by absolute path, and
// whether the family's own list should be replaced.
func (p *Plugin) desired(f *family, s *Settings) (map[string]string, bool) {
	files := map[string]string{}
	switch f.name {
	case "debian":
		codename := p.release()["VERSION_CODENAME"]
		if codename == "" {
			codename = p.release()["UBUNTU_CODENAME"]
		}
		for _, r := range s.Apt {
			files[path.Join(aptDir, prefix+r.Name+".sources")] = aptSources(r, codename)
			if r.Key != "" {
				files[aptKeyPath(r.Name)] = normKey(r.Key)
			}
		}
		if s.Replace && len(s.Apt) > 0 {
			files[aptList] = header + "# Repositories are in " + aptDir + "/" + prefix + "*.sources\n"
		}
		return files, s.Replace && len(s.Apt) > 0
	case "fedora":
		for _, r := range s.Dnf {
			files[path.Join(dnfDir, prefix+safe(r.ID)+".repo")] = dnfRepo(r)
			if r.Key != "" {
				files[rpmKeyPath(r.ID)] = normKey(r.Key)
			}
		}
		return files, s.Replace && len(s.Dnf) > 0
	}
	return files, false
}

func aptKeyPath(name string) string { return path.Join(aptKeyDir, prefix+name+".asc") }
func rpmKeyPath(id string) string   { return path.Join(rpmKeyDir, rpmKeyStem+safe(id)) }
func safe(id string) string         { return strings.ReplaceAll(strings.ToLower(id), ":", "_") }

func normKey(k string) string {
	return strings.TrimSpace(strings.ReplaceAll(k, "\r\n", "\n")) + "\n"
}

func aptSources(r AptRepo, codename string) string {
	sub := func(s string) string { return strings.ReplaceAll(s, "{codename}", codename) }
	types := "deb"
	if r.Source {
		types = "deb deb-src"
	}
	var b strings.Builder
	b.WriteString(header)
	fmt.Fprintf(&b, "Types: %s\nURIs: %s\nSuites: %s\n", types, strings.Join(strings.Fields(r.URL), " "), sub(r.Suites))
	if r.Components != "" {
		fmt.Fprintf(&b, "Components: %s\n", r.Components)
	}
	if r.Architectures != "" {
		fmt.Fprintf(&b, "Architectures: %s\n", r.Architectures)
	}
	switch {
	case r.Key != "":
		fmt.Fprintf(&b, "Signed-By: %s\n", aptKeyPath(r.Name))
	case r.SignedBy != "":
		fmt.Fprintf(&b, "Signed-By: %s\n", r.SignedBy)
	}
	if !on(r.Enabled) {
		b.WriteString("Enabled: no\n")
	}
	return b.String()
}

func dnfRepo(r DnfRepo) string {
	yn := func(b *bool) string {
		if on(b) {
			return "1"
		}
		return "0"
	}
	name := r.Name
	if name == "" {
		name = r.ID
	}
	var b strings.Builder
	b.WriteString(header)
	fmt.Fprintf(&b, "[%s]\nname=%s\n", r.ID, name)
	if r.BaseURL != "" {
		fmt.Fprintf(&b, "baseurl=%s\n", strings.Join(strings.Fields(r.BaseURL), " "))
	}
	if r.Metalink != "" {
		fmt.Fprintf(&b, "metalink=%s\n", r.Metalink)
	}
	if r.Mirrorlist != "" {
		fmt.Fprintf(&b, "mirrorlist=%s\n", r.Mirrorlist)
	}
	fmt.Fprintf(&b, "enabled=%s\ngpgcheck=%s\n", yn(r.Enabled), yn(r.GPGCheck))
	switch {
	case r.Key != "":
		fmt.Fprintf(&b, "gpgkey=file://%s\n", rpmKeyPath(r.ID))
	case r.KeyURL != "":
		fmt.Fprintf(&b, "gpgkey=%s\n", r.KeyURL)
	}
	keys := make([]string, 0, len(r.Options))
	for k := range r.Options {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%v\n", k, r.Options[k])
	}
	return b.String()
}

// ours reports whether a file in the repository or key directories is
// one the agent writes.
func ours(name string) bool {
	return strings.HasPrefix(name, prefix) || strings.HasPrefix(name, rpmKeyStem)
}

// repoFiles lists the repository files in the family's directory.
func (p *Plugin) repoFiles(f *family) []string {
	entries, _ := os.ReadDir(p.Host.Path(f.dir))
	var out []string
	for _, e := range entries {
		if e.Type().IsRegular() && slices.Contains(f.exts, filepath.Ext(e.Name())) {
			out = append(out, e.Name())
		}
	}
	return out
}

// managedFiles lists the files the agent wrote: repositories and keys.
func (p *Plugin) managedFiles(f *family) []string {
	var out []string
	for _, d := range []string{f.dir, f.keyDir} {
		entries, _ := os.ReadDir(p.Host.Path(d))
		for _, e := range entries {
			if e.Type().IsRegular() && ours(e.Name()) {
				out = append(out, path.Join(d, e.Name()))
			}
		}
	}
	return out
}

// unwanted lists the existing repository files the settings take away.
func (p *Plugin) unwanted(f *family, s *Settings, replace bool) []string {
	var out []string
	for _, n := range p.repoFiles(f) {
		if ours(n) {
			continue
		}
		drop := replace
		for _, pat := range s.Remove {
			if ok, _ := path.Match(pat, n); ok {
				drop = true
			}
		}
		if drop {
			out = append(out, path.Join(f.dir, n))
		}
	}
	return out
}

func (p *Plugin) Check(_ context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	f, err := p.family()
	if err != nil {
		return plugin.NotSupported("%v", err)
	}
	want, replace := p.desired(f, s)
	for _, fp := range sortedKeys(want) {
		if got, _, _ := sys.ReadFileOr(p.Host.Path(fp)); got != want[fp] {
			return plugin.Drift("%s is missing or changed", fp)
		}
	}
	for _, fp := range p.managedFiles(f) {
		if _, ok := want[fp]; !ok {
			return plugin.Drift("%s is no longer in the profile", fp)
		}
	}
	if extra := p.unwanted(f, s, replace); len(extra) > 0 {
		return plugin.Drift("repositories to remove are still there: %s", strings.Join(extra, ", "))
	}
	rec, err := p.load()
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if back := p.toRestore(rec, want, s, replace); len(back) > 0 {
		return plugin.Drift("repositories to put back: %s", strings.Join(back, ", "))
	}
	if f.name == "debian" && len(s.Apt) == 0 || f.name == "fedora" && len(s.Dnf) == 0 {
		if len(s.Remove) == 0 {
			return plugin.Result{State: plugin.OK, Reason: "no repositories for this distro family; left as is"}
		}
	}
	return plugin.Ok()
}

// toRestore lists recorded originals the settings no longer take away.
func (p *Plugin) toRestore(rec *record, want map[string]string, s *Settings, replace bool) []string {
	var out []string
	for _, fp := range sortedKeys(rec.Files) {
		if _, ok := want[fp]; ok {
			continue
		}
		if replace {
			continue
		}
		matched := false
		for _, pat := range s.Remove {
			if ok, _ := path.Match(pat, path.Base(fp)); ok {
				matched = true
			}
		}
		if !matched {
			out = append(out, fp)
		}
	}
	return out
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	f, err := p.family()
	if err != nil {
		return plugin.NotSupported("%v", err)
	}
	if r := p.Check(ctx, raw); r.State == plugin.OK {
		return r
	}
	snap := p.snapshot(f)
	if err := p.apply(f, s); err != nil {
		p.rollback(snap)
		return plugin.Fail("%v", err)
	}
	if out, err := p.Host.Run(ctx, f.env, f.refresh[0], f.refresh[1:]...); err != nil {
		p.rollback(snap)
		_, _ = p.Host.Run(ctx, f.env, f.refresh[0], f.refresh[1:]...)
		return plugin.Fail("%s rejected the repositories, so the previous list was put back: %v", f.refresh[0], firstLine(out, err))
	}
	return p.Check(ctx, raw)
}

func (p *Plugin) apply(f *family, s *Settings) error {
	rec, err := p.load()
	if err != nil {
		return err
	}
	want, replace := p.desired(f, s)
	// Put back originals the settings no longer take away.
	for _, fp := range p.toRestore(rec, want, s, replace) {
		if err := p.restoreOne(rec, fp); err != nil {
			return err
		}
	}
	// Take away what the settings don't want, recording it first.
	for _, fp := range p.unwanted(f, s, replace) {
		if err := p.keep(rec, fp); err != nil {
			return err
		}
		if err := os.Remove(p.Host.Path(fp)); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", fp, err)
		}
	}
	for _, fp := range p.managedFiles(f) {
		if _, ok := want[fp]; !ok {
			if err := os.Remove(p.Host.Path(fp)); err != nil && !os.IsNotExist(err) {
				return fmt.Errorf("remove %s: %w", fp, err)
			}
		}
	}
	for _, fp := range sortedKeys(want) {
		hp := p.Host.Path(fp)
		if got, _, _ := sys.ReadFileOr(hp); got == want[fp] {
			continue
		}
		if !ours(path.Base(fp)) {
			// The main list (sources.list) is overwritten; keep the original.
			if err := p.keep(rec, fp); err != nil {
				return err
			}
		}
		if err := sys.WriteFileAtomic(hp, []byte(want[fp]), 0o644); err != nil {
			return fmt.Errorf("write %s: %w", fp, err)
		}
	}
	return nil
}

// Remove deletes the agent's repositories and keys and puts back every
// repository file it took away or overwrote.
func (p *Plugin) Remove(ctx context.Context) plugin.Result {
	f, err := p.family()
	if err != nil {
		return plugin.Ok() // nothing was ever applied here
	}
	rec, err := p.load()
	if err != nil {
		return plugin.Fail("%v", err)
	}
	changed := false
	for _, fp := range p.managedFiles(f) {
		if err := os.Remove(p.Host.Path(fp)); err != nil && !os.IsNotExist(err) {
			return plugin.Fail("remove %s: %v", fp, err)
		}
		changed = true
	}
	for _, fp := range sortedKeys(rec.Files) {
		if err := p.restoreOne(rec, fp); err != nil {
			return plugin.Fail("%v", err)
		}
		changed = true
	}
	if changed {
		_, _ = p.Host.Run(ctx, f.env, f.refresh[0], f.refresh[1:]...)
	}
	return plugin.Ok()
}

func (p *Plugin) StatusItems(context.Context) map[string]any { return nil }

// --- originals ---

type original struct {
	Existed bool   `json:"existed"`
	Content string `json:"content,omitempty"`
	Mode    uint32 `json:"mode,omitempty"`
}

type record struct {
	Files map[string]original `json:"files"`
}

func (p *Plugin) load() (*record, error) {
	r := &record{Files: map[string]original{}}
	b, ok, err := sys.ReadFileOr(p.Host.Path(recordFile))
	if err != nil || !ok {
		return r, err
	}
	if err := json.Unmarshal([]byte(b), r); err != nil {
		return nil, fmt.Errorf("read %s: %w", recordFile, err)
	}
	if r.Files == nil {
		r.Files = map[string]original{}
	}
	return r, nil
}

func (p *Plugin) save(r *record) error {
	if err := os.MkdirAll(p.Host.Path(path.Dir(recordFile)), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(r, "", "  ")
	return sys.WriteFileAtomic(p.Host.Path(recordFile), b, 0o600)
}

// keep records a file's original content once, before it changes.
func (p *Plugin) keep(r *record, fp string) error {
	if _, ok := r.Files[fp]; ok {
		return nil
	}
	hp := p.Host.Path(fp)
	o := original{Mode: 0o644}
	if st, err := os.Stat(hp); err == nil {
		if st.Size() > maxOriginal {
			return fmt.Errorf("%s is too large to keep a copy of", fp)
		}
		b, err := os.ReadFile(hp)
		if err != nil {
			return err
		}
		o = original{Existed: true, Content: string(b), Mode: uint32(st.Mode().Perm())}
	}
	r.Files[fp] = o
	if err := p.save(r); err != nil {
		return fmt.Errorf("record original of %s: %w", fp, err)
	}
	return nil
}

func (p *Plugin) restoreOne(r *record, fp string) error {
	o := r.Files[fp]
	hp := p.Host.Path(fp)
	if o.Existed {
		if err := sys.WriteFileAtomic(hp, []byte(o.Content), os.FileMode(o.Mode)); err != nil {
			return fmt.Errorf("put back %s: %w", fp, err)
		}
	} else if err := os.Remove(hp); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove %s: %w", fp, err)
	}
	delete(r.Files, fp)
	return p.save(r)
}

// --- rollback ---

type snapshot struct {
	dirs  []string
	files map[string]*original // nil value: did not exist
}

// snapshot copies the family's repository and key directories, its main
// list and the record, so a rejected change can be undone exactly.
func (p *Plugin) snapshot(f *family) *snapshot {
	s := &snapshot{dirs: []string{f.dir, f.keyDir}, files: map[string]*original{}}
	single := []string{recordFile}
	if f.list != "" {
		single = append(single, f.list)
	}
	for _, d := range s.dirs {
		entries, _ := os.ReadDir(p.Host.Path(d))
		for _, e := range entries {
			if e.Type().IsRegular() {
				single = append(single, path.Join(d, e.Name()))
			}
		}
	}
	for _, fp := range single {
		hp := p.Host.Path(fp)
		st, err := os.Stat(hp)
		if err != nil {
			s.files[fp] = nil
			continue
		}
		b, err := os.ReadFile(hp)
		if err != nil {
			continue
		}
		s.files[fp] = &original{Existed: true, Content: string(b), Mode: uint32(st.Mode().Perm())}
	}
	return s
}

func (p *Plugin) rollback(s *snapshot) {
	for _, d := range s.dirs {
		entries, _ := os.ReadDir(p.Host.Path(d))
		for _, e := range entries {
			fp := path.Join(d, e.Name())
			if _, ok := s.files[fp]; !ok && e.Type().IsRegular() {
				_ = os.Remove(p.Host.Path(fp))
			}
		}
	}
	for fp, o := range s.files {
		hp := p.Host.Path(fp)
		if o == nil {
			_ = os.Remove(hp)
			continue
		}
		if got, _, _ := sys.ReadFileOr(hp); got != o.Content {
			_ = sys.WriteFileAtomic(hp, []byte(o.Content), os.FileMode(o.Mode))
		}
	}
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func firstLine(out string, err error) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "E:") || strings.HasPrefix(l, "Error") {
			return strings.TrimSpace(l)
		}
	}
	return err.Error()
}
