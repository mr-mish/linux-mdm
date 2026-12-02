package firewall

import (
	"encoding/json"

	"github.com/mr-mish/linux-mdm/internal/catalog"
)

// Schema describes security.firewall for the console and server.
var Schema = catalog.Domain{
	Domain:    Domain,
	Title:     "Firewall",
	Category:  "Network",
	Summary:   "Turn on the host firewall, deny inbound traffic by default and allow only the listed ports.",
	Platforms: "ufw on Ubuntu and Debian, firewalld on Fedora.",
	OnRetire:  "The firewall stays on with its rules.",
	Fields: []catalog.Field{
		{Key: "enabled", Type: catalog.Bool, Label: "Firewall on", Help: "Off only reports; the agent never turns a firewall off."},
		{Key: "default_incoming", Type: catalog.String, Label: "Inbound traffic", Options: []catalog.Option{{Value: "deny", Label: "Deny unless allowed"}, {Value: "allow", Label: "Allow (ufw only)"}}},
		{Key: "allow", Type: catalog.List, Label: "Allowed inbound ports", Help: "For example 8443/tcp or 60000:61000/udp.", Pattern: `[0-9]{1,5}(:[0-9]{1,5})?/(tcp|udp)`, PatternHelp: "use PORT/tcp, PORT/udp or FROM:TO/tcp", Placeholder: "8443/tcp", Suggestions: []string{"80/tcp", "443/tcp", "3389/tcp", "5900/tcp", "8443/tcp"}},
		{Key: "keep_ssh", Type: catalog.Bool, Tristate: true, Label: "Always allow SSH (22/tcp)", Help: "On unless turned off, so remote devices can't be locked out.", Advanced: true},
	},
	Recommended: map[string]any{"enabled": true, "default_incoming": "deny", "allow": []any{"8443/tcp"}},
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }
