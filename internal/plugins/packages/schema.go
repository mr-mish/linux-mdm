package packages

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
)

// PackagePattern is a valid package name, as a catalog pattern.
const PackagePattern = `[a-zA-Z0-9][a-zA-Z0-9.+_-]*`

// Schema describes packages.required for the console and server.
var Schema = catalog.Domain{
	Domain:    Domain,
	Title:     "Required software",
	Category:  "Software",
	Summary:   "Install packages that every device must have.",
	Platforms: "apt on Ubuntu, Debian and Raspberry Pi OS; dnf on Fedora.",
	OnRetire:  "Installed packages stay.",
	Fields: []catalog.Field{
		{Key: "required", Type: catalog.List, Label: "Packages on every device", Pattern: PackagePattern, PatternHelp: "a package name", Placeholder: "curl", Suggestions: []string{"curl", "git", "vim", "htop", "openssh-server", "auditd"}},
		{Key: "by_family", Type: catalog.Object, Label: "Packages per distro family", Help: "For packages whose names differ between distros.", Fields: []catalog.Field{
			{Key: "debian", Type: catalog.List, Label: "Ubuntu, Debian, Raspberry Pi OS", Pattern: PackagePattern, PatternHelp: "a package name", Suggestions: []string{"unattended-upgrades", "apparmor-utils"}},
			{Key: "fedora", Type: catalog.List, Label: "Fedora", Pattern: PackagePattern, PatternHelp: "a package name", Suggestions: []string{"dnf-automatic", "policycoreutils"}},
		}},
	},
	Recommended: map[string]any{"required": []any{"curl", "git"}},
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error {
	var s Settings
	if err := plugin.Decode(raw, &s); err != nil {
		return err
	}
	for fam, names := range s.ByFamily {
		if fam != "debian" && fam != "fedora" {
			return fmt.Errorf("by_family: unknown family %q (use debian or fedora)", fam)
		}
		for _, n := range names {
			if !pkgName.MatchString(n) {
				return fmt.Errorf("invalid package name %q", n)
			}
		}
	}
	if slices.ContainsFunc(s.Required, func(n string) bool { return !pkgName.MatchString(n) }) {
		return fmt.Errorf("invalid package name in required")
	}
	return nil
}
