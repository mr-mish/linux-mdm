// Package custom implements the "custom.settings" domain: settings no
// other domain covers. It writes whole files, sets keys in INI and key
// files, sets GNOME dconf keys, and installs Firefox and Chrome/Chromium
// enterprise policies. Everything it changes is recorded first, so a key
// or file that leaves the profile goes back to what the device had.
package custom

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/plugins/dconf"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "custom.settings"

const (
	// originalsFile is kept apart from the agent's state directory, which
	// re-enrolling moves aside.
	originalsFile = "/var/lib/linux-mdm-settings/originals.json"
	dconfKeyfile  = "/etc/dconf/db/local.d/60-linux-mdm-custom"
	dconfLocks    = "/etc/dconf/db/local.d/locks/60-linux-mdm-custom"
	firefoxFile   = "/etc/firefox/policies/policies.json"

	maxContent  = 256 << 10
	maxOriginal = 1 << 20
)

// chromeFiles are where Google Chrome, Chromium and Ubuntu's Chromium
// read managed policies. All are written, so a browser installed later
// picks them up.
var chromeFiles = []string{
	"/etc/opt/chrome/policies/managed/linux-mdm.json",
	"/etc/chromium/policies/managed/linux-mdm.json",
	"/etc/chromium-browser/policies/managed/linux-mdm.json",
}

// File is a whole file.
type File struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	Mode    string `json:"mode,omitempty"`
}

// Key is one key in an INI or key file.
type Key struct {
	Path    string `json:"path"`
	Section string `json:"section,omitempty"`
	Key     string `json:"key"`
	Value   string `json:"value"`
}

// DconfKey is one GNOME setting.
type DconfKey struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Lock  bool   `json:"lock,omitempty"`
}

// Settings for custom.settings.
type Settings struct {
	Files   []File     `json:"files,omitempty"`
	Keys    []Key      `json:"keys,omitempty"`
	Dconf   []DconfKey `json:"dconf,omitempty"`
	Firefox string     `json:"firefox_policies,omitempty"`
	Chrome  string     `json:"chrome_policies,omitempty"`
}

var (
	modeRe    = regexp.MustCompile(`^0?[0-7]{3}$`)
	keyRe     = regexp.MustCompile(`^[A-Za-z0-9_.@:/\-\[\]]+$`)
	dconfRe   = regexp.MustCompile(`^(/[A-Za-z0-9_.-]+){2,}$`)
	forbidden = []string{"/proc", "/sys", "/dev", "/run", "/var/lib/linux-mdm", "/var/lib/linux-mdm-settings", "/etc/linux-mdm"}
)

func checkPath(what, p string) error {
	if p == "" {
		return fmt.Errorf("%s: path is required", what)
	}
	if !strings.HasPrefix(p, "/") || path.Clean(p) != p || p == "/" {
		return fmt.Errorf("%s: %q must be a full path like /etc/example.conf", what, p)
	}
	for _, f := range forbidden {
		if p == f || strings.HasPrefix(p, f+"/") {
			return fmt.Errorf("%s: %s is off limits", what, p)
		}
	}
	return nil
}

func singleLine(what, s string) error {
	if strings.ContainsAny(s, "\n\r") {
		return fmt.Errorf("%s must be a single line", what)
	}
	return nil
}

// policyJSON checks a browser policy object and renders it.
func policyJSON(what, s string, wrap bool) (string, error) {
	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(s))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil || obj == nil {
		return "", fmt.Errorf("%s must be a JSON object, like {\"DisableTelemetry\": true}", what)
	}
	if wrap {
		if _, ok := obj["policies"]; !ok || len(obj) != 1 {
			obj = map[string]any{"policies": obj}
		}
	}
	b, err := json.MarshalIndent(obj, "", "  ")
	if err != nil {
		return "", err
	}
	return string(b) + "\n", nil
}

func parse(raw json.RawMessage) (*Settings, error) {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return nil, err
	}
	if len(s.Files)+len(s.Keys)+len(s.Dconf) == 0 && strings.TrimSpace(s.Firefox) == "" && strings.TrimSpace(s.Chrome) == "" {
		return nil, fmt.Errorf("add at least one file, key, GNOME setting or browser policy")
	}
	if len(s.Files) > 50 || len(s.Keys) > 200 || len(s.Dconf) > 200 {
		return nil, fmt.Errorf("at most 50 files, 200 keys and 200 GNOME settings")
	}
	reserved := map[string]bool{firefoxFile: true}
	for _, c := range chromeFiles {
		reserved[c] = true
	}
	files := map[string]bool{}
	for i, f := range s.Files {
		what := fmt.Sprintf("files[%d]", i)
		if err := checkPath(what, f.Path); err != nil {
			return nil, err
		}
		if reserved[f.Path] {
			return nil, fmt.Errorf("%s: set browser policies with the browser policy settings instead of %s", what, f.Path)
		}
		if files[f.Path] {
			return nil, fmt.Errorf("%s: %s is listed twice", what, f.Path)
		}
		files[f.Path] = true
		if len(f.Content) > maxContent {
			return nil, fmt.Errorf("%s: content must be at most 256 KB", what)
		}
		if f.Mode != "" && !modeRe.MatchString(f.Mode) {
			return nil, fmt.Errorf("%s: mode %q must be octal, like 0644", what, f.Mode)
		}
	}
	keys := map[string]bool{}
	for i, k := range s.Keys {
		what := fmt.Sprintf("keys[%d]", i)
		if err := checkPath(what, k.Path); err != nil {
			return nil, err
		}
		if files[k.Path] || reserved[k.Path] {
			return nil, fmt.Errorf("%s: %s is also written as a whole file", what, k.Path)
		}
		if !keyRe.MatchString(k.Key) {
			return nil, fmt.Errorf("%s: %q is not a valid key name", what, k.Key)
		}
		if strings.ContainsAny(k.Section, "[]") {
			return nil, fmt.Errorf("%s: write the section name without brackets", what)
		}
		for _, e := range []error{singleLine(what+".section", k.Section), singleLine(what+".value", k.Value)} {
			if e != nil {
				return nil, e
			}
		}
		id := k.Path + "\x00" + k.Section + "\x00" + k.Key
		if keys[id] {
			return nil, fmt.Errorf("%s: %s [%s] %s is listed twice", what, k.Path, k.Section, k.Key)
		}
		keys[id] = true
	}
	dkeys := map[string]bool{}
	for i, d := range s.Dconf {
		what := fmt.Sprintf("dconf[%d]", i)
		if !dconfRe.MatchString(d.Key) {
			return nil, fmt.Errorf("%s: %q must be a full key path, like /org/gnome/desktop/interface/clock-format", what, d.Key)
		}
		if strings.TrimSpace(d.Value) == "" {
			return nil, fmt.Errorf("%s: value is required; text values need quotes, like '24h'", what)
		}
		if err := singleLine(what+".value", d.Value); err != nil {
			return nil, err
		}
		if dkeys[d.Key] {
			return nil, fmt.Errorf("%s: %s is listed twice", what, d.Key)
		}
		dkeys[d.Key] = true
	}
	if strings.TrimSpace(s.Firefox) != "" {
		if _, err := policyJSON("firefox_policies", s.Firefox, true); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(s.Chrome) != "" {
		if _, err := policyJSON("chrome_policies", s.Chrome, false); err != nil {
			return nil, err
		}
	}
	return &s, nil
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }

type wantFile struct {
	content string
	mode    os.FileMode
}

// wanted lists every whole file the settings write, browser policies
// included.
func (s *Settings) wanted() map[string]wantFile {
	w := map[string]wantFile{}
	for _, f := range s.Files {
		mode := os.FileMode(0o644)
		if f.Mode != "" {
			m, _ := strconv.ParseUint(f.Mode, 8, 32)
			mode = os.FileMode(m)
		}
		w[f.Path] = wantFile{f.Content, mode}
	}
	if strings.TrimSpace(s.Firefox) != "" {
		c, _ := policyJSON("", s.Firefox, true)
		w[firefoxFile] = wantFile{c, 0o644}
	}
	if strings.TrimSpace(s.Chrome) != "" {
		c, _ := policyJSON("", s.Chrome, false)
		for _, p := range chromeFiles {
			w[p] = wantFile{c, 0o644}
		}
	}
	return w
}

func keyID(path, section, key string) string { return path + "\x00" + section + "\x00" + key }

func dconfGroups(ks []DconfKey, locked bool) map[string][][2]string {
	g := map[string][][2]string{}
	for _, k := range ks {
		if locked && !k.Lock {
			continue
		}
		dir, name := path.Split(k.Key)
		dir = strings.Trim(dir, "/")
		g[dir] = append(g[dir], [2]string{name, k.Value})
	}
	return g
}

func dconfFiles(ks []DconfKey) dconf.Files {
	f := dconf.Files{dconfKeyfile: dconf.Keyfile(dconfGroups(ks, false))}
	if l := dconfGroups(ks, true); len(l) > 0 {
		f[dconfLocks] = dconf.Locks(l)
	}
	return f
}

// original is what a file was before the agent first changed it.
type original struct {
	Existed bool   `json:"existed"`
	Content string `json:"content,omitempty"`
	Mode    uint32 `json:"mode,omitempty"`
}

type keyOriginal struct {
	Path    string `json:"path"`
	Section string `json:"section"`
	Key     string `json:"key"`
	Existed bool   `json:"existed"`
	Value   string `json:"value,omitempty"`
}

// originals records everything the agent changed, so it can be undone.
type originals struct {
	Files map[string]original `json:"files"`
	Keys  []keyOriginal       `json:"keys"`
	// Created lists key files that didn't exist before.
	Created map[string]bool `json:"created"`
}

// Plugin implements custom.settings.
type Plugin struct{ Host sys.Host }

func New(h sys.Host) *Plugin     { return &Plugin{Host: h} }
func (p *Plugin) Domain() string { return Domain }

func (p *Plugin) load() (*originals, error) {
	o := &originals{Files: map[string]original{}, Created: map[string]bool{}}
	b, ok, err := sys.ReadFileOr(p.Host.Path(originalsFile))
	if err != nil || !ok {
		return o, err
	}
	if err := json.Unmarshal([]byte(b), o); err != nil {
		return nil, fmt.Errorf("read %s: %w", originalsFile, err)
	}
	if o.Files == nil {
		o.Files = map[string]original{}
	}
	if o.Created == nil {
		o.Created = map[string]bool{}
	}
	return o, nil
}

func (p *Plugin) save(o *originals) error {
	if err := os.MkdirAll(p.Host.Path(path.Dir(originalsFile)), 0o700); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(o, "", "  ")
	return sys.WriteFileAtomic(p.Host.Path(originalsFile), b, 0o600)
}

func (p *Plugin) Check(_ context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	return p.check(s)
}

func (p *Plugin) check(s *Settings) plugin.Result {
	want := s.wanted()
	for _, fp := range sortedKeys(want) {
		w := want[fp]
		got, ok, _ := sys.ReadFileOr(p.Host.Path(fp))
		if !ok || got != w.content {
			return plugin.Drift("%s is missing or changed", fp)
		}
		if st, err := os.Stat(p.Host.Path(fp)); err == nil && st.Mode().Perm() != w.mode {
			return plugin.Drift("%s has mode %04o, not %04o", fp, st.Mode().Perm(), w.mode)
		}
	}
	for _, k := range s.Keys {
		content, _, _ := sys.ReadFileOr(p.Host.Path(k.Path))
		if v, ok := getKey(content, k.Section, k.Key); !ok || v != k.Value {
			return plugin.Drift("%s: %s is not %s", k.Path, describe(k.Section, k.Key), k.Value)
		}
	}
	if o, err := p.load(); err == nil {
		for fp := range o.Files {
			if _, ok := want[fp]; !ok {
				return plugin.Drift("%s is no longer in the profile and must be put back", fp)
			}
		}
		set := map[string]bool{}
		for _, k := range s.Keys {
			set[keyID(k.Path, k.Section, k.Key)] = true
		}
		for _, k := range o.Keys {
			if !set[keyID(k.Path, k.Section, k.Key)] {
				return plugin.Drift("%s: %s is no longer in the profile and must be put back", k.Path, describe(k.Section, k.Key))
			}
		}
	}
	leftover := []string{dconfKeyfile, dconfLocks}
	if len(s.Dconf) > 0 {
		leftover = nil
		if !hasLocks(s.Dconf) {
			leftover = []string{dconfLocks}
		}
	}
	for _, f := range leftover {
		if _, err := os.Stat(p.Host.Path(f)); err == nil {
			return plugin.Drift("%s is no longer needed", f)
		}
	}
	if len(s.Dconf) > 0 {
		if dconf.Supported(p.Host) != nil {
			return plugin.Result{State: plugin.OK, Reason: "GNOME settings skipped: GNOME or dconf is not installed"}
		}
		if r := dconf.Check(p.Host, dconf.User, dconfFiles(s.Dconf), "GNOME settings"); r.State != plugin.OK {
			return r
		}
	}
	return plugin.Ok()
}

func hasLocks(ks []DconfKey) bool {
	for _, k := range ks {
		if k.Lock {
			return true
		}
	}
	return false
}

func describe(section, key string) string {
	if section == "" {
		return key
	}
	return "[" + section + "] " + key
}

func sortedKeys[V any](m map[string]V) []string {
	ks := make([]string, 0, len(m))
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	s, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	o, err := p.load()
	if err != nil {
		return plugin.Fail("%v", err)
	}
	want := s.wanted()
	set := map[string]bool{}
	for _, k := range s.Keys {
		set[keyID(k.Path, k.Section, k.Key)] = true
	}
	// First put back what left the profile.
	if err := p.restore(o, func(fp string) bool { _, ok := want[fp]; return ok }, func(k keyOriginal) bool { return set[keyID(k.Path, k.Section, k.Key)] }); err != nil {
		return plugin.Fail("%v", err)
	}
	for _, fp := range sortedKeys(want) {
		if err := p.writeFile(o, fp, want[fp]); err != nil {
			return plugin.Fail("%v", err)
		}
	}
	if err := p.writeKeys(o, s.Keys); err != nil {
		return plugin.Fail("%v", err)
	}
	if len(s.Dconf) > 0 && dconf.Supported(p.Host) == nil {
		if !hasLocks(s.Dconf) {
			if err := os.Remove(p.Host.Path(dconfLocks)); err != nil && !os.IsNotExist(err) {
				return plugin.Fail("%v", err)
			}
		}
		if err := dconf.Write(ctx, p.Host, dconf.User, dconfFiles(s.Dconf)); err != nil {
			return plugin.Fail("%v", err)
		}
	} else if len(s.Dconf) == 0 {
		if err := dconf.Remove(ctx, p.Host, dconfKeyfile, dconfLocks); err != nil {
			return plugin.Fail("%v", err)
		}
	}
	return p.check(s)
}

// writeFile records the file's original once, then writes it.
func (p *Plugin) writeFile(o *originals, fp string, w wantFile) error {
	hp := p.Host.Path(fp)
	if st, err := os.Stat(hp); err == nil && st.IsDir() {
		return fmt.Errorf("%s is a directory", fp)
	}
	if _, ok := o.Files[fp]; !ok {
		orig := original{}
		if st, err := os.Stat(hp); err == nil {
			if st.Size() > maxOriginal {
				return fmt.Errorf("%s is larger than 1 MB, so it can't be replaced and put back", fp)
			}
			b, err := os.ReadFile(hp)
			if err != nil {
				return err
			}
			orig = original{Existed: true, Content: string(b), Mode: uint32(st.Mode().Perm())}
		}
		o.Files[fp] = orig
		if err := p.save(o); err != nil {
			return fmt.Errorf("record original of %s: %w", fp, err)
		}
	}
	if err := os.MkdirAll(path.Dir(hp), 0o755); err != nil {
		return err
	}
	if err := sys.WriteFileAtomic(hp, []byte(w.content), w.mode); err != nil {
		return fmt.Errorf("write %s: %w", fp, err)
	}
	return os.Chmod(hp, w.mode)
}

// writeKeys records each key's original value once, then sets the keys,
// one write per file.
func (p *Plugin) writeKeys(o *originals, keys []Key) error {
	byFile := map[string][]Key{}
	for _, k := range keys {
		byFile[k.Path] = append(byFile[k.Path], k)
	}
	known := map[string]bool{}
	for _, k := range o.Keys {
		known[keyID(k.Path, k.Section, k.Key)] = true
	}
	for _, fp := range sortedKeys(byFile) {
		hp := p.Host.Path(fp)
		content, exists, err := sys.ReadFileOr(hp)
		if err != nil {
			return err
		}
		changed := false
		for _, k := range byFile[fp] {
			if !known[keyID(k.Path, k.Section, k.Key)] {
				v, had := getKey(content, k.Section, k.Key)
				o.Keys = append(o.Keys, keyOriginal{Path: fp, Section: k.Section, Key: k.Key, Existed: had, Value: v})
				if !exists {
					o.Created[fp] = true
				}
				changed = true
			}
		}
		if changed {
			if err := p.save(o); err != nil {
				return fmt.Errorf("record original keys of %s: %w", fp, err)
			}
		}
		next := content
		for _, k := range byFile[fp] {
			if v, ok := getKey(next, k.Section, k.Key); !ok || v != k.Value {
				next = setKey(next, k.Section, k.Key, k.Value)
			}
		}
		if next == content && exists {
			continue
		}
		mode := os.FileMode(0o644)
		if st, err := os.Stat(hp); err == nil {
			mode = st.Mode().Perm()
		}
		if err := os.MkdirAll(path.Dir(hp), 0o755); err != nil {
			return err
		}
		if err := sys.WriteFileAtomic(hp, []byte(next), mode); err != nil {
			return fmt.Errorf("write %s: %w", fp, err)
		}
	}
	return nil
}

// restore puts back every recorded file and key that keep doesn't want.
func (p *Plugin) restore(o *originals, keepFile func(string) bool, keepKey func(keyOriginal) bool) error {
	for _, fp := range sortedKeys(o.Files) {
		if keepFile(fp) {
			continue
		}
		orig := o.Files[fp]
		hp := p.Host.Path(fp)
		if orig.Existed {
			if err := sys.WriteFileAtomic(hp, []byte(orig.Content), os.FileMode(orig.Mode)); err != nil {
				return fmt.Errorf("put back %s: %w", fp, err)
			}
			_ = os.Chmod(hp, os.FileMode(orig.Mode))
		} else if err := os.Remove(hp); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove %s: %w", fp, err)
		}
		delete(o.Files, fp)
		if err := p.save(o); err != nil {
			return err
		}
	}
	var kept []keyOriginal
	byFile := map[string][]keyOriginal{}
	for _, k := range o.Keys {
		if keepKey(k) {
			kept = append(kept, k)
		} else {
			byFile[k.Path] = append(byFile[k.Path], k)
		}
	}
	if len(byFile) == 0 {
		return nil
	}
	stillUsed := map[string]bool{}
	for _, k := range kept {
		stillUsed[k.Path] = true
	}
	for _, fp := range sortedKeys(byFile) {
		hp := p.Host.Path(fp)
		content, exists, err := sys.ReadFileOr(hp)
		if err != nil {
			return err
		}
		if !exists {
			continue
		}
		for _, k := range byFile[fp] {
			if k.Existed {
				content = setKey(content, k.Section, k.Key, k.Value)
			} else {
				content = delKey(content, k.Section, k.Key)
			}
		}
		if o.Created[fp] && !stillUsed[fp] && onlyHeaders(content) {
			if err := os.Remove(hp); err != nil {
				return err
			}
			continue
		}
		mode := os.FileMode(0o644)
		if st, err := os.Stat(hp); err == nil {
			mode = st.Mode().Perm()
		}
		if err := sys.WriteFileAtomic(hp, []byte(content), mode); err != nil {
			return fmt.Errorf("put back %s: %w", fp, err)
		}
	}
	for fp := range byFile {
		if !stillUsed[fp] {
			delete(o.Created, fp)
		}
	}
	o.Keys = kept
	return p.save(o)
}

// onlyHeaders reports whether a file has nothing but section headers and
// blank lines left: the agent created it and its keys are gone.
func onlyHeaders(content string) bool {
	for _, l := range lines(content) {
		if _, ok := header(l); !ok && strings.TrimSpace(l) != "" {
			return false
		}
	}
	return true
}

func (p *Plugin) StatusItems(context.Context) map[string]any { return nil }

// Remove puts back every file and key and removes the GNOME settings.
func (p *Plugin) Remove(ctx context.Context) plugin.Result {
	o, err := p.load()
	if err != nil {
		return plugin.Fail("%v", err)
	}
	none := func(string) bool { return false }
	if err := p.restore(o, none, func(keyOriginal) bool { return false }); err != nil {
		return plugin.Fail("%v", err)
	}
	if err := dconf.Remove(ctx, p.Host, dconfKeyfile, dconfLocks); err != nil {
		return plugin.Fail("%v", err)
	}
	return plugin.Ok()
}

// Schema describes custom.settings for the console and server.
var Schema = catalog.Domain{
	Domain:    Domain,
	Title:     "Custom settings",
	Category:  "Custom",
	Summary:   "Settings no other restriction covers: whole files, keys in INI and config files, GNOME dconf keys, and Firefox and Chrome policies.",
	Platforms: "All distributions. GNOME settings are skipped where GNOME isn't installed. Browser policies apply to Firefox and to Google Chrome and Chromium.",
	OnRetire:  "Every file and key goes back to what the device had before, and the GNOME settings and browser policies are removed.",
	Fields: []catalog.Field{
		{Key: "firefox_policies", Type: catalog.Text, Label: "Firefox policies",
			Help:        `A JSON object of Firefox enterprise policies, written to ` + firefoxFile + `. See mozilla.github.io/policy-templates.`,
			Placeholder: `{"DisableTelemetry": true, "Homepage": {"URL": "https://intranet.example.com", "Locked": true}}`},
		{Key: "chrome_policies", Type: catalog.Text, Label: "Chrome and Chromium policies",
			Help:        "A JSON object of Chrome enterprise policies, written to the managed policy folders of Google Chrome and Chromium. See chromeenterprise.google/policies.",
			Placeholder: `{"MetricsReportingEnabled": false, "HomepageLocation": "https://intranet.example.com"}`},
		{Key: "dconf", Type: catalog.Rows, Label: "GNOME settings", Max: catalog.I(200),
			Help: "Any dconf key. Values are GVariant text: true, 300, 'text in quotes', ['a', 'b']. A locked key can't be changed by the user.",
			Fields: []catalog.Field{
				{Key: "key", Type: catalog.String, Label: "Key", Required: true, Placeholder: "/org/gnome/desktop/interface/clock-format", Pattern: `(/[A-Za-z0-9_.-]+){2,}`, PatternHelp: "a full key path starting with /"},
				{Key: "value", Type: catalog.String, Label: "Value", Required: true, Placeholder: "'24h'"},
				{Key: "lock", Type: catalog.Bool, Label: "Lock it so users can't change it"},
			}},
		{Key: "keys", Type: catalog.Rows, Label: "Keys in config files", Max: catalog.I(200),
			Help: "Set one KEY=VALUE line in an INI-style file, keeping the rest of the file as it is. Leave the section empty for files without [sections].",
			Fields: []catalog.Field{
				{Key: "path", Type: catalog.String, Label: "File", Required: true, Placeholder: "/etc/systemd/logind.conf", Pattern: `/.+`, PatternHelp: "a full path starting with /"},
				{Key: "section", Type: catalog.String, Label: "Section", Placeholder: "Login"},
				{Key: "key", Type: catalog.String, Label: "Key", Required: true, Placeholder: "HandleLidSwitch"},
				{Key: "value", Type: catalog.String, Label: "Value", Required: true, Placeholder: "suspend"},
			}},
		{Key: "files", Type: catalog.Rows, Label: "Files", Max: catalog.I(50),
			Help: "Write a whole file, owned by root. A file that was there before comes back when it leaves the profile.",
			Fields: []catalog.Field{
				{Key: "path", Type: catalog.String, Label: "Path", Required: true, Placeholder: "/etc/profile.d/company.sh", Pattern: `/.+`, PatternHelp: "a full path starting with /"},
				{Key: "content", Type: catalog.Text, Label: "Content", Placeholder: "export COMPANY=Example"},
				{Key: "mode", Type: catalog.String, Label: "Permissions", Placeholder: "0644", Pattern: `0?[0-7]{3}`, PatternHelp: "octal, like 0644"},
			}},
	},
	Recommended: map[string]any{
		"firefox_policies": "{\n  \"DisableTelemetry\": true,\n  \"DisableFirefoxStudies\": true\n}",
		"chrome_policies":  "{\n  \"MetricsReportingEnabled\": false\n}",
	},
}
