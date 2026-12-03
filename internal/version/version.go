// Package version holds the build version, set with
// -ldflags "-X github.com/mr-mish/linux-mdm/internal/version.Version=..."
// The Makefile and Dockerfile take it from the VERSION file at the top of
// the repository, so the server and the agent packages it ships always
// carry the same number.
package version

import (
	"strconv"
	"strings"
)

var Version = "dev"

// Compare compares dotted versions number by number; non-numeric parts
// compare as strings. Good enough for our own package versions.
func Compare(a, b string) int {
	split := func(v string) []string {
		return strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' || r == '+' || r == '~' })
	}
	pa, pb := split(a), split(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		if i >= len(pa) {
			return -1
		}
		if i >= len(pb) {
			return 1
		}
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
		case pa[i] != pb[i]:
			return strings.Compare(pa[i], pb[i])
		}
	}
	return 0
}

// Numbered reports whether v looks like a release number (starts with a
// digit), as opposed to "dev" or a git hash.
func Numbered(v string) bool {
	return v != "" && v[0] >= '0' && v[0] <= '9'
}

// Outdated reports whether an agent running have should move to want.
// An agent without a release number (a "dev" build) is outdated whenever
// a numbered release is available.
func Outdated(have, want string) bool {
	if !Numbered(want) || have == want {
		return false
	}
	if !Numbered(have) {
		return true
	}
	return Compare(have, want) < 0
}
