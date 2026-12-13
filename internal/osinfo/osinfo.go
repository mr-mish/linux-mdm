// Package osinfo collects basic facts about the local Linux system.
package osinfo

import (
	"bufio"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/version"
)

// ParseOSRelease parses the os-release(5) format.
func ParseOSRelease(r io.Reader) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		out[strings.TrimSpace(k)] = v
	}
	return out
}

func readOSRelease() map[string]string {
	for _, p := range []string{"/etc/os-release", "/usr/lib/os-release"} {
		if f, err := os.Open(p); err == nil {
			defer f.Close()
			return ParseOSRelease(f)
		}
	}
	return map[string]string{}
}

func readTrim(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Collect gathers DeviceInfo for this machine.
func Collect() protocol.DeviceInfo {
	rel := readOSRelease()
	host, _ := os.Hostname()
	fips := pki.FIPSState()
	return protocol.DeviceInfo{
		FIPSMode:     fips.Enabled,
		FIPSModule:   fips.Module,
		Hostname:     host,
		OSID:         rel["ID"],
		OSVersion:    rel["VERSION_ID"],
		OSPretty:     rel["PRETTY_NAME"],
		Kernel:       readTrim("/proc/sys/kernel/osrelease"),
		Arch:         runtime.GOARCH,
		AgentVersion: version.Version,
		MachineID:    readTrim("/etc/machine-id"),
	}
}

// Family returns "debian" or "fedora" for the distro families linux-mdm
// supports, or "" if unknown.
func Family(rel map[string]string) string {
	ids := strings.Fields(rel["ID"] + " " + rel["ID_LIKE"])
	for _, id := range ids {
		switch id {
		case "debian", "ubuntu", "raspbian":
			return "debian"
		case "fedora", "rhel", "centos":
			return "fedora"
		}
	}
	return ""
}

// ReadOSReleaseAt parses os-release from an explicit path.
func ReadOSReleaseAt(path string) map[string]string {
	f, err := os.Open(path)
	if err != nil {
		return map[string]string{}
	}
	defer f.Close()
	return ParseOSRelease(f)
}
