// Package registry lists every payload plugin: its catalog entry, a
// host-free settings validator for the server, and a constructor for the
// agent. Adding a domain means adding one entry here.
package registry

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/plugin"
	"github.com/mr-mish/linux-mdm/internal/plugins/banner"
	"github.com/mr-mish/linux-mdm/internal/plugins/compliance"
	"github.com/mr-mish/linux-mdm/internal/plugins/custom"
	"github.com/mr-mish/linux-mdm/internal/plugins/firewall"
	"github.com/mr-mish/linux-mdm/internal/plugins/kernel"
	"github.com/mr-mish/linux-mdm/internal/plugins/lockdown"
	"github.com/mr-mish/linux-mdm/internal/plugins/lockout"
	"github.com/mr-mish/linux-mdm/internal/plugins/packages"
	"github.com/mr-mish/linux-mdm/internal/plugins/passwords"
	"github.com/mr-mish/linux-mdm/internal/plugins/peripherals"
	"github.com/mr-mish/linux-mdm/internal/plugins/repositories"
	"github.com/mr-mish/linux-mdm/internal/plugins/screenlock"
	"github.com/mr-mish/linux-mdm/internal/plugins/services"
	"github.com/mr-mish/linux-mdm/internal/plugins/sshd"
	"github.com/mr-mish/linux-mdm/internal/plugins/updates"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

// Entry is one domain.
type Entry struct {
	Schema   catalog.Domain
	Validate func(json.RawMessage) error
	New      func(h sys.Host, probe func(context.Context) error) plugin.Plugin
}

func simple[P plugin.Plugin](f func(sys.Host) P) func(sys.Host, func(context.Context) error) plugin.Plugin {
	return func(h sys.Host, _ func(context.Context) error) plugin.Plugin { return f(h) }
}

// Entries lists every domain.
var Entries = []Entry{
	{firewall.Schema, firewall.Validate, func(h sys.Host, probe func(context.Context) error) plugin.Plugin { return firewall.New(h, probe) }},
	{sshd.Schema, sshd.Validate, simple(sshd.New)},
	{peripherals.Schema, peripherals.Validate, simple(peripherals.New)},
	{screenlock.Schema, screenlock.Validate, simple(screenlock.New)},
	{lockdown.Schema, lockdown.Validate, simple(lockdown.New)},
	{passwords.Schema, passwords.Validate, simple(passwords.New)},
	{lockout.Schema, lockout.Validate, simple(lockout.New)},
	{banner.Schema, banner.Validate, simple(banner.New)},
	{kernel.Schema, kernel.Validate, simple(kernel.New)},
	{services.Schema, services.Validate, simple(services.New)},
	{packages.Schema, packages.Validate, simple(packages.New)},
	{packages.BlockedSchema, packages.ValidateBlocked, simple(packages.NewBlocked)},
	{repositories.Schema, repositories.Validate, simple(repositories.New)},
	{updates.Schema, updates.Validate, simple(updates.New)},
	{compliance.EncryptionSchema, compliance.ValidateEncryption, simple(compliance.NewEncryption)},
	{compliance.MACSchema, compliance.ValidateMAC, simple(compliance.NewMAC)},
	{custom.Schema, custom.Validate, simple(custom.New)},
}

// Catalog returns the schemas, ordered by category and then as listed.
func Catalog() []catalog.Domain {
	order := map[string]int{}
	for i, c := range catalog.Categories {
		order[c] = i
	}
	out := make([]catalog.Domain, len(Entries))
	for i, e := range Entries {
		out[i] = e.Schema
	}
	sort.SliceStable(out, func(i, j int) bool { return order[out[i].Category] < order[out[j].Category] })
	return out
}

// Lookup finds a domain.
func Lookup(domain string) (*Entry, bool) {
	for i := range Entries {
		if Entries[i].Schema.Domain == domain {
			return &Entries[i], true
		}
	}
	return nil, false
}

// Validate checks settings for a domain: types and limits from the
// catalog first (clear messages), then the plugin's own rules.
func Validate(domain string, settings json.RawMessage) error {
	e, ok := Lookup(domain)
	if !ok {
		known := make([]string, len(Entries))
		for i, e := range Entries {
			known[i] = e.Schema.Domain
		}
		return fmt.Errorf("unknown domain %q (known: %s)", domain, strings.Join(known, ", "))
	}
	if err := e.Schema.Validate(settings); err != nil {
		return err
	}
	if len(settings) == 0 {
		settings = json.RawMessage(`{}`)
	}
	return e.Validate(settings)
}

// Plugins builds every plugin for a host, keyed by domain.
func Plugins(h sys.Host, probe func(context.Context) error) map[string]plugin.Plugin {
	m := map[string]plugin.Plugin{}
	for _, e := range Entries {
		p := e.New(h, probe)
		m[p.Domain()] = p
	}
	return m
}
