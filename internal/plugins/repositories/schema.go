package repositories

import "github.com/mr-mish/linux-mdm/internal/catalog"

const (
	urlPattern  = `\S+( \S+)*`
	keyHelp     = "Paste the repository's public key (-----BEGIN PGP PUBLIC KEY BLOCK-----). The agent installs it for this repository only."
	wordPattern = `[A-Za-z0-9{}$/._~+-]+( [A-Za-z0-9{}$/._~+-]+)*`
)

// Schema describes software.repositories for the console and server.
var Schema = catalog.Domain{
	Domain:   Domain,
	Title:    "Package repositories",
	Category: "Software",
	Summary:  "Add, remove or replace the repositories devices install software from: APT sources on Ubuntu, Debian and Raspberry Pi OS, and dnf .repo files on Fedora and RHEL.",
	Platforms: "apt on Ubuntu, Debian and Raspberry Pi OS (any architecture, including arm64); dnf on Fedora and RHEL. " +
		"Each device uses the list for its own distro family and leaves the other alone.",
	OnRetire: "The profile's repositories and keys are removed and every repository file it removed or overwrote comes back.",
	Fields: []catalog.Field{
		{Key: "replace_existing", Type: catalog.Bool, Label: "Replace the device's whole repository list",
			Help: "Off: the repositories below are added and everything else stays. On: only the repositories below are left, for each distro family you list repositories for; " +
				"/etc/apt/sources.list is emptied and every other file in sources.list.d or yum.repos.d is taken away (and kept, to put back later). " +
				"Include the distro's own repositories, or devices get no updates."},
		{Key: "apt", Type: catalog.Rows, Label: "APT repositories (Ubuntu, Debian, Raspberry Pi OS)", Max: catalog.I(50),
			Help: "Written as /etc/apt/sources.list.d/linux-mdm-NAME.sources. {codename} in Suites becomes the device's release name (noble, bookworm, ...).",
			Fields: []catalog.Field{
				{Key: "name", Type: catalog.String, Label: "Name", Required: true, Placeholder: "company", Pattern: `[a-z0-9][a-z0-9._-]{0,63}`, PatternHelp: "lower-case letters, digits, '.', '_' or '-'"},
				{Key: "url", Type: catalog.String, Label: "URL", Required: true, Placeholder: "https://apt.example.com/ubuntu", Pattern: urlPattern, PatternHelp: "one or more URLs separated by spaces"},
				{Key: "suites", Type: catalog.String, Label: "Suites", Required: true, Placeholder: "{codename} {codename}-updates", Pattern: wordPattern, PatternHelp: "names separated by spaces"},
				{Key: "components", Type: catalog.String, Label: "Components", Placeholder: "main", Pattern: wordPattern, PatternHelp: "names separated by spaces; leave empty for a flat repository (suite ending in /)"},
				{Key: "key", Type: catalog.Text, Label: "Signing key", Help: keyHelp, Placeholder: "-----BEGIN PGP PUBLIC KEY BLOCK-----"},
				{Key: "signed_by", Type: catalog.String, Label: "Or a keyring already on the device", Placeholder: "/usr/share/keyrings/ubuntu-archive-keyring.gpg", Pattern: `/\S+`, PatternHelp: "a full path starting with /", Advanced: true},
				{Key: "architectures", Type: catalog.String, Label: "Architectures", Placeholder: "amd64 arm64", Pattern: wordPattern, PatternHelp: "names separated by spaces", Advanced: true},
				{Key: "source", Type: catalog.Bool, Label: "Also source packages (deb-src)", Advanced: true},
				{Key: "enabled", Type: catalog.Bool, Tristate: true, Label: "Enabled", Help: "Off writes the repository but disables it.", Advanced: true},
			}},
		{Key: "dnf", Type: catalog.Rows, Label: "dnf repositories (Fedora, RHEL)", Max: catalog.I(50),
			Help: "Written as /etc/yum.repos.d/linux-mdm-ID.repo. $releasever and $basearch work as usual.",
			Fields: []catalog.Field{
				{Key: "id", Type: catalog.String, Label: "ID", Required: true, Placeholder: "company", Pattern: `[A-Za-z0-9][A-Za-z0-9._:-]{0,63}`, PatternHelp: "letters, digits, '.', '_', ':' or '-'"},
				{Key: "name", Type: catalog.String, Label: "Name", Placeholder: "Company packages"},
				{Key: "baseurl", Type: catalog.String, Label: "Base URL", Placeholder: "https://rpm.example.com/fedora/$releasever/$basearch", Pattern: urlPattern, PatternHelp: "one or more URLs separated by spaces"},
				{Key: "key", Type: catalog.Text, Label: "Signing key", Help: keyHelp, Placeholder: "-----BEGIN PGP PUBLIC KEY BLOCK-----"},
				{Key: "gpgkey_url", Type: catalog.String, Label: "Or a key URL", Placeholder: "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-fedora-$releasever-$basearch", Advanced: true},
				{Key: "gpgcheck", Type: catalog.Bool, Tristate: true, Label: "Check package signatures", Help: "On unless you turn it off. Needs a key.", Advanced: true},
				{Key: "metalink", Type: catalog.String, Label: "Metalink", Placeholder: "https://mirrors.fedoraproject.org/metalink?repo=fedora-$releasever&arch=$basearch", Advanced: true},
				{Key: "mirrorlist", Type: catalog.String, Label: "Mirror list", Advanced: true},
				{Key: "enabled", Type: catalog.Bool, Tristate: true, Label: "Enabled", Help: "Off writes the repository but disables it.", Advanced: true},
				{Key: "options", Type: catalog.Map, Label: "Other options", Help: "Any other .repo option, like priority or sslverify.", Pattern: `[a-z][a-z0-9_]*`, PatternHelp: "a lower-case option name", Advanced: true},
			}},
		{Key: "remove", Type: catalog.List, Label: "Remove these repository files", Pattern: `[A-Za-z0-9._*+-]+`, PatternHelp: "a file name; * matches anything",
			Help:        "Existing files in /etc/apt/sources.list.d or /etc/yum.repos.d to take away on every device, like google-chrome.list or docker-ce.repo. They come back when they leave this list or the profile is removed. Not needed with Replace.",
			Placeholder: "google-chrome.list", Suggestions: []string{"google-chrome.list", "docker.list", "docker-ce.repo", "vscode.list", "vscode.repo"}},
	},
	Recommended: map[string]any{
		"apt": []any{map[string]any{"name": "company", "url": "https://apt.example.com/ubuntu", "suites": "{codename}", "components": "main"}},
	},
}
