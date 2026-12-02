package sshd

import (
	"encoding/json"

	"github.com/mr-mish/linux-mdm/internal/catalog"
)

// Schema describes security.ssh for the console and server.
var Schema = catalog.Domain{
	Domain:    Domain,
	Title:     "SSH server hardening",
	Category:  "Network",
	Summary:   "Harden the OpenSSH server: root login, passwords, X11 forwarding and login attempts.",
	Platforms: "Devices with the OpenSSH server installed; others report unsupported.",
	OnRetire:  "Removed; the distro's SSH defaults apply again.",
	Fields: []catalog.Field{
		{Key: "permit_root_login", Type: catalog.String, Label: "Root login", Options: []catalog.Option{{Value: "no", Label: "Not allowed"}, {Value: "prohibit-password", Label: "Keys only"}, {Value: "yes", Label: "Allowed"}}},
		{Key: "password_authentication", Type: catalog.Bool, Tristate: true, Label: "Password login", Help: "Off allows only key-based login."},
		{Key: "x11_forwarding", Type: catalog.Bool, Tristate: true, Label: "X11 forwarding"},
		{Key: "max_auth_tries", Type: catalog.Int, Label: "Login attempts per connection", Min: catalog.I(1), Max: catalog.I(10)},
	},
	Recommended: map[string]any{"permit_root_login": "no", "password_authentication": false, "x11_forwarding": false, "max_auth_tries": 4},
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }
