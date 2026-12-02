package screenlock

import (
	"encoding/json"

	"github.com/mr-mish/linux-mdm/internal/catalog"
)

// Schema describes desktop.screenlock for the console and server.
var Schema = catalog.Domain{
	Domain:    Domain,
	Title:     "Screen lock",
	Category:  "Desktop",
	Summary:   "Blank and lock the screen after a period of inactivity. Users can't change it in Settings.",
	Platforms: "GNOME desktops. Devices without GNOME report unsupported.",
	OnRetire:  "Removed; users' own settings apply again.",
	Fields: []catalog.Field{
		{Key: "idle_delay_seconds", Type: catalog.Int, Label: "Blank the screen after", Unit: "seconds", Min: catalog.I(1), Max: catalog.I(3600), Placeholder: "300"},
		{Key: "lock_delay_seconds", Type: catalog.Int, Label: "Then lock after", Unit: "seconds", Min: catalog.I(0), Max: catalog.I(3600), Placeholder: "0", Help: "0 locks as soon as the screen blanks."},
	},
	Recommended: map[string]any{"idle_delay_seconds": 300, "lock_delay_seconds": 0},
}

// Validate checks settings without a host.
func Validate(raw json.RawMessage) error { _, err := parse(raw); return err }
