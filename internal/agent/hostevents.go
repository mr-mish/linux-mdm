package agent

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// BootID returns the kernel's ID for the current boot.
func BootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

const sessionsDir = "/run/systemd/sessions"

// readSessions reads logind's session files: session ID to its fields.
func readSessions(dir string) map[string]map[string]string {
	out := map[string]map[string]string{}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, ent := range ents {
		if !ent.Type().IsRegular() || strings.Contains(ent.Name(), ".") {
			continue
		}
		f, err := os.Open(filepath.Join(dir, ent.Name()))
		if err != nil {
			continue
		}
		kv := map[string]string{}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			if k, v, ok := strings.Cut(sc.Text(), "="); ok {
				kv[k] = v
			}
		}
		f.Close()
		out[ent.Name()] = kv
	}
	return out
}

// Sessions returns the logged-in user sessions (not greeters or system
// sessions) by session ID, with their user names.
func Sessions() map[string]string {
	out := map[string]string{}
	for id, kv := range readSessions(sessionsDir) {
		if kv["CLASS"] == "user" && kv["USER"] != "" {
			out[id] = kv["USER"]
		}
	}
	return out
}

// ConsoleUser returns the user of the active session on the main seat,
// or of any active user session, or "".
func ConsoleUser() string {
	var any []string
	for _, kv := range readSessions(sessionsDir) {
		if kv["CLASS"] != "user" || kv["ACTIVE"] != "1" || kv["USER"] == "" {
			continue
		}
		if kv["SEAT"] == "seat0" {
			return kv["USER"]
		}
		any = append(any, kv["USER"])
	}
	sort.Strings(any)
	if len(any) > 0 {
		return any[0]
	}
	return ""
}

// NetState summarises the addresses of the interfaces that are up, so a
// change shows as a different string.
func NetState() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	var parts []string
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if ip, ok := a.(*net.IPNet); ok && ip.IP.IsLinkLocalUnicast() {
				continue
			}
			parts = append(parts, i.Name+"="+a.String())
		}
	}
	sort.Strings(parts)
	return strings.Join(parts, ",")
}
