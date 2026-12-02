// Package kernel implements the "security.kernel" domain: kernel and
// network hardening through sysctl, persisted in /etc/sysctl.d and
// applied to the running kernel straight away.
package kernel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

const Domain = "security.kernel"

const (
	confPath   = "/etc/sysctl.d/60-linux-mdm.conf"
	limitsPath = "/etc/security/limits.d/60-linux-mdm-core.conf"
)

type toggle struct {
	key, label, help string
	values           [][2]string
}

var toggles = []toggle{
	{"disable_core_dumps", "Disable core dumps", "Crashing programs don't write memory dumps that could hold passwords or keys.",
		[][2]string{{"fs.suid_dumpable", "0"}}},
	{"restrict_kernel_logs", "Restrict kernel logs to admins", "Only root can read dmesg.",
		[][2]string{{"kernel.dmesg_restrict", "1"}}},
	{"hide_kernel_pointers", "Hide kernel addresses", "Makes kernel exploits harder.",
		[][2]string{{"kernel.kptr_restrict", "2"}}},
	{"restrict_ptrace", "Restrict debugging of other processes", "A process can only be traced by its parent, so malware can't read other programs' memory. Debuggers still work when they start the program.",
		[][2]string{{"kernel.yama.ptrace_scope", "1"}}},
	{"full_aslr", "Full address space randomization", "",
		[][2]string{{"kernel.randomize_va_space", "2"}}},
	{"disable_unprivileged_bpf", "Block unprivileged eBPF", "Can't be undone until the device restarts.",
		[][2]string{{"kernel.unprivileged_bpf_disabled", "1"}}},
	{"protect_links", "Protect hard and symbolic links", "Stops link tricks in shared directories like /tmp.",
		[][2]string{{"fs.protected_hardlinks", "1"}, {"fs.protected_symlinks", "1"}}},
	{"disable_ip_forwarding", "Disable IP forwarding", "The device doesn't route traffic for others. Don't use on Docker or VM hosts, which need forwarding.",
		[][2]string{{"net.ipv4.ip_forward", "0"}, {"net.ipv6.conf.all.forwarding", "0"}}},
	{"ignore_icmp_redirects", "Ignore and don't send ICMP redirects", "Stops traffic being rerouted by forged redirects.",
		[][2]string{{"net.ipv4.conf.all.accept_redirects", "0"}, {"net.ipv4.conf.default.accept_redirects", "0"}, {"net.ipv4.conf.all.secure_redirects", "0"}, {"net.ipv4.conf.all.send_redirects", "0"}, {"net.ipv6.conf.all.accept_redirects", "0"}, {"net.ipv6.conf.default.accept_redirects", "0"}}},
	{"ignore_source_routes", "Reject source-routed packets", "",
		[][2]string{{"net.ipv4.conf.all.accept_source_route", "0"}, {"net.ipv6.conf.all.accept_source_route", "0"}}},
	{"syn_cookies", "SYN flood protection", "",
		[][2]string{{"net.ipv4.tcp_syncookies", "1"}}},
	{"log_martians", "Log packets with impossible addresses", "",
		[][2]string{{"net.ipv4.conf.all.log_martians", "1"}}},
	{"ignore_broadcast_pings", "Ignore broadcast pings", "",
		[][2]string{{"net.ipv4.icmp_echo_ignore_broadcasts", "1"}}},
}

var keyRE = regexp.MustCompile(`^[a-z0-9_]+(\.[a-zA-Z0-9_-]+)+$`)

// KeyPattern is a sysctl key, as a catalog pattern.
const KeyPattern = `[a-z0-9_]+(\.[a-zA-Z0-9_-]+)+`

type parsed struct {
	values    [][2]string // sorted by key
	coreDumps bool
}

func parse(raw json.RawMessage) (*parsed, error) {
	var s map[string]json.RawMessage
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, fmt.Errorf("invalid settings: %w", err)
	}
	known := map[string]toggle{}
	for _, t := range toggles {
		known[t.key] = t
	}
	vals := map[string]string{}
	p := &parsed{}
	for k, v := range s {
		if k == "custom" {
			continue
		}
		t, ok := known[k]
		if !ok {
			return nil, fmt.Errorf("invalid settings: unknown setting %q", k)
		}
		var on bool
		if err := json.Unmarshal(v, &on); err != nil {
			return nil, fmt.Errorf("%s must be true or false", k)
		}
		if !on {
			continue
		}
		p.coreDumps = p.coreDumps || k == "disable_core_dumps"
		for _, kv := range t.values {
			vals[kv[0]] = kv[1]
		}
	}
	if v, ok := s["custom"]; ok && string(v) != "null" {
		var m map[string]any
		dec := json.NewDecoder(bytes.NewReader(v))
		dec.UseNumber()
		if err := dec.Decode(&m); err != nil {
			return nil, fmt.Errorf("custom must be key: value pairs")
		}
		for ck, cv := range m {
			if !keyRE.MatchString(ck) {
				return nil, fmt.Errorf("custom: %q is not a sysctl key", ck)
			}
			val := strings.Join(strings.Fields(fmt.Sprint(cv)), " ")
			if val == "" || strings.ContainsAny(val, "\n=") {
				return nil, fmt.Errorf("custom: invalid value for %s", ck)
			}
			if prev, dup := vals[ck]; dup && prev != val {
				return nil, fmt.Errorf("custom %s = %s conflicts with a hardening option that sets %s", ck, val, prev)
			}
			vals[ck] = val
		}
	}
	for k, v := range vals {
		p.values = append(p.values, [2]string{k, v})
	}
	sort.Slice(p.values, func(i, j int) bool { return p.values[i][0] < p.values[j][0] })
	return p, nil
}

func render(p *parsed) string {
	var b strings.Builder
	b.WriteString("# Managed by linux-mdm. Do not edit; changes are reverted.\n")
	for _, kv := range p.values {
		fmt.Fprintf(&b, "%s = %s\n", kv[0], kv[1])
	}
	return b.String()
}

const limits = "# Managed by linux-mdm. Do not edit; changes are reverted.\n* hard core 0\n"

func procPath(key string) string { return "/proc/sys/" + strings.ReplaceAll(key, ".", "/") }

// Plugin implements security.kernel.
type Plugin struct{ Host sys.Host }

func New(h sys.Host) *Plugin     { return &Plugin{Host: h} }
func (p *Plugin) Domain() string { return Domain }

// live returns the running value, or ok=false if the kernel has no such key.
func (p *Plugin) live(key string) (string, bool) {
	v, ok, _ := sys.ReadFileOr(p.Host.Path(procPath(key)))
	return strings.Join(strings.Fields(v), " "), ok
}

func (p *Plugin) Check(_ context.Context, raw json.RawMessage) plugin.Result {
	want, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if got, _, _ := sys.ReadFileOr(p.Host.Path(confPath)); got != render(want) {
		return plugin.Drift("%s is missing or changed", confPath)
	}
	if want.coreDumps {
		if got, _, _ := sys.ReadFileOr(p.Host.Path(limitsPath)); got != limits {
			return plugin.Drift("%s is missing or changed", limitsPath)
		}
	}
	var missing []string
	for _, kv := range want.values {
		got, ok := p.live(kv[0])
		if !ok {
			missing = append(missing, kv[0])
			continue
		}
		if got != kv[1] {
			return plugin.Drift("%s is %s, want %s", kv[0], got, kv[1])
		}
	}
	if len(missing) > 0 {
		return plugin.Result{State: plugin.OK, Reason: "not available in this kernel: " + strings.Join(missing, ", ")}
	}
	return plugin.Ok()
}

func (p *Plugin) Apply(ctx context.Context, raw json.RawMessage) plugin.Result {
	want, err := parse(raw)
	if err != nil {
		return plugin.Fail("%v", err)
	}
	if err := sys.WriteFileAtomic(p.Host.Path(confPath), []byte(render(want)), 0o644); err != nil {
		return plugin.Fail("write %s: %v", confPath, err)
	}
	if want.coreDumps {
		if err := sys.WriteFileAtomic(p.Host.Path(limitsPath), []byte(limits), 0o644); err != nil {
			return plugin.Fail("write %s: %v", limitsPath, err)
		}
	} else if err := os.Remove(p.Host.Path(limitsPath)); err != nil && !os.IsNotExist(err) {
		return plugin.Fail("remove %s: %v", limitsPath, err)
	}
	var failed []string
	for _, kv := range want.values {
		if got, ok := p.live(kv[0]); !ok || got == kv[1] {
			continue
		}
		if err := os.WriteFile(p.Host.Path(procPath(kv[0])), []byte(kv[1]+"\n"), 0o644); err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", kv[0], err))
		}
	}
	if len(failed) > 0 {
		return plugin.Fail("could not set %s", strings.Join(failed, "; "))
	}
	return p.Check(ctx, raw)
}

func (p *Plugin) StatusItems(context.Context) map[string]any {
	items := map[string]any{}
	if v, ok := p.live("kernel.randomize_va_space"); ok {
		items["kernel.aslr"] = v
	}
	if v, ok := p.live("net.ipv4.ip_forward"); ok {
		items["network.ip_forward"] = v == "1"
	}
	return items
}

// Remove deletes the managed files. Running values stay until a restart.
func (p *Plugin) Remove(context.Context) plugin.Result {
	for _, f := range []string{confPath, limitsPath} {
		if err := os.Remove(p.Host.Path(f)); err != nil && !os.IsNotExist(err) {
			return plugin.Fail("remove %s: %v", f, err)
		}
	}
	return plugin.Ok()
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }

// Schema describes security.kernel for the console and server.
var Schema = func() catalog.Domain {
	d := catalog.Domain{
		Domain:    Domain,
		Title:     "Kernel and network hardening",
		Category:  "System hardening",
		Summary:   "Harden the kernel and network stack with sysctl settings, applied immediately and kept across restarts.",
		Platforms: "All distributions. Settings the kernel doesn't have are skipped and noted.",
		OnRetire:  "Removed; the distro defaults apply after the next restart.",
		Recommended: map[string]any{
			"disable_core_dumps": true, "restrict_kernel_logs": true, "hide_kernel_pointers": true, "full_aslr": true,
			"protect_links": true, "ignore_icmp_redirects": true, "ignore_source_routes": true, "syn_cookies": true,
		},
	}
	for _, t := range toggles {
		d.Fields = append(d.Fields, catalog.Field{Key: t.key, Type: catalog.Bool, Label: t.label, Help: t.help})
	}
	d.Fields = append(d.Fields, catalog.Field{Key: "custom", Type: catalog.Map, Label: "Other sysctl settings", Help: "Any sysctl key and value, for example vm.swappiness: 10.", Pattern: KeyPattern, PatternHelp: "a sysctl key such as vm.swappiness", Advanced: true})
	return d
}()
