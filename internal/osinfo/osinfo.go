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
		Serial:       Serial(),
	}
}

// Serial returns the hardware serial number: DMI's product serial on PCs
// and VMs (readable by root), the device tree's on a Raspberry Pi, or ""
// when the machine reports none or a placeholder.
func Serial() string {
	for _, p := range []string{"/sys/class/dmi/id/product_serial", "/sys/firmware/devicetree/base/serial-number"} {
		if s := CleanSerial(readTrim(p)); s != "" {
			return s
		}
	}
	return ""
}

// CleanSerial drops NUL bytes and the placeholders firmware fills in when
// a vendor set no serial.
func CleanSerial(s string) string {
	s = strings.TrimSpace(strings.Trim(s, "\x00"))
	l := strings.ToLower(s)
	switch {
	case s == "", strings.Trim(s, "0") == "", strings.Trim(l, "x") == "",
		strings.Contains(l, "to be filled"), strings.Contains(l, "default string"), strings.Contains(l, "not specified"),
		strings.Contains(l, "system serial number"), strings.Contains(l, "not applicable"), l == "none", l == "n/a", l == "123456789":
		return ""
	}
	return s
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
