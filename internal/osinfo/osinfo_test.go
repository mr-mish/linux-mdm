package osinfo

import (
	"strings"
	"testing"
)

func TestParseOSRelease(t *testing.T) {
	// Raspberry Pi OS (64-bit) os-release.
	in := `PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"
NAME="Debian GNU/Linux"
VERSION_ID="12"
# comment
ID=debian
HOME_URL='https://www.debian.org/'
`
	m := ParseOSRelease(strings.NewReader(in))
	if m["ID"] != "debian" || m["VERSION_ID"] != "12" || m["PRETTY_NAME"] != "Debian GNU/Linux 12 (bookworm)" || m["HOME_URL"] != "https://www.debian.org/" {
		t.Fatalf("parsed: %v", m)
	}
}

func TestCollectFillsArch(t *testing.T) {
	if Collect().Arch == "" {
		t.Fatal("arch empty")
	}
}

func TestFamily(t *testing.T) {
	cases := map[string]string{"ubuntu|debian": "debian", "raspbian|debian": "debian", "debian|": "debian", "fedora|": "fedora", "rocky|rhel centos fedora": "fedora", "arch|": ""}
	for in, want := range cases {
		id, like, _ := strings.Cut(in, "|")
		if got := Family(map[string]string{"ID": id, "ID_LIKE": like}); got != want {
			t.Errorf("%s: got %q want %q", in, got, want)
		}
	}
}

func TestCleanSerial(t *testing.T) {
	for in, want := range map[string]string{
		"PF3ABC12\n":             "PF3ABC12",
		"10000000abcdef12\x00":   "10000000abcdef12",
		"To Be Filled By O.E.M.": "",
		"Default string":         "",
		"System Serial Number":   "",
		"0000000000":             "",
		"":                       "",
		"VMware-56 4d 7a 1b":     "VMware-56 4d 7a 1b",
		"Not Specified":          "",
	} {
		if got := CleanSerial(in); got != want {
			t.Errorf("CleanSerial(%q) = %q, want %q", in, got, want)
		}
	}
}
