package registry

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/catalog"
	"github.com/mr-mish/linux-mdm/internal/sys"
)

func sample(f catalog.Field) any {
	switch f.Type {
	case catalog.Bool:
		return true
	case catalog.Int:
		if f.Max != nil {
			return *f.Max
		}
		return 1
	case catalog.String:
		if len(f.Options) > 0 {
			return f.Options[0].Value
		}
		return f.Placeholder
	case catalog.Text:
		return "text"
	case catalog.List:
		if len(f.Suggestions) > 0 {
			return []any{f.Suggestions[0]}
		}
		return []any{f.Placeholder}
	case catalog.Map:
		return map[string]any{}
	case catalog.Object:
		m := map[string]any{}
		for _, sub := range f.Fields {
			m[sub.Key] = sample(sub)
		}
		return m
	case catalog.Rows:
		m := map[string]any{}
		for _, sub := range f.Fields {
			m[sub.Key] = sample(sub)
		}
		return []any{m}
	}
	return nil
}

// Every domain's recommended settings are valid, and every field in the
// catalog is one the plugin understands.
func TestCatalogMatchesPlugins(t *testing.T) {
	seen := map[string]bool{}
	cats := map[string]bool{}
	for _, c := range catalog.Categories {
		cats[c] = true
	}
	for _, e := range Entries {
		d := e.Schema
		if seen[d.Domain] {
			t.Fatalf("%s listed twice", d.Domain)
		}
		seen[d.Domain] = true
		if !cats[d.Category] || d.Title == "" || d.Summary == "" || len(d.Fields) == 0 {
			t.Errorf("%s: incomplete schema", d.Domain)
		}
		rec, _ := json.Marshal(d.Recommended)
		if err := Validate(d.Domain, rec); err != nil {
			t.Errorf("%s: recommended settings rejected: %v", d.Domain, err)
		}
		for _, f := range d.Fields {
			s := map[string]any{}
			for k, v := range d.Recommended {
				s[k] = v
			}
			s[f.Key] = sample(f)
			raw, _ := json.Marshal(s)
			if err := Validate(d.Domain, raw); err != nil && strings.Contains(err.Error(), "unknown") {
				t.Errorf("%s: field %s not understood by the plugin: %v", d.Domain, f.Key, err)
			}
		}
		if err := Validate(d.Domain, json.RawMessage(`{"no_such_setting": true}`)); err == nil {
			t.Errorf("%s: unknown setting accepted", d.Domain)
		}
	}
	p := Plugins(sys.NewFake(t), nil)
	if len(p) != len(Entries) {
		t.Fatalf("%d plugins for %d entries", len(p), len(Entries))
	}
	for d := range seen {
		if p[d] == nil {
			t.Errorf("no plugin for %s", d)
		}
	}
	if err := Validate("no.such", nil); err == nil {
		t.Fatal("unknown domain accepted")
	}
}

func TestCatalogValidationMessages(t *testing.T) {
	cases := map[string]string{
		`{"max_attempts": 50}`:                     "max_attempts must be between 1 and 20",
		`{"max_attempts": "5"}`:                    "max_attempts must be a number",
		`{"max_attempts": 5, "include_root": "y"}`: "include_root must be true or false",
		`{}`: "max_attempts is required",
	}
	for in, want := range cases {
		err := Validate("security.lockout", json.RawMessage(in))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", in, err, want)
		}
	}
	if err := Validate("security.firewall", json.RawMessage(`{"enabled": true, "allow": ["22"]}`)); err == nil || !strings.Contains(err.Error(), "PORT/tcp") {
		t.Errorf("port pattern: %v", err)
	}
	if err := Validate("system.services", json.RawMessage(`{"masked": ["sshd"]}`)); err == nil || !strings.Contains(err.Error(), "can't be stopped") {
		t.Errorf("protected service: %v", err)
	}
	if err := Validate("packages.blocked", json.RawMessage(`{"blocked": ["mdm-agent"]}`)); err == nil {
		t.Error("blocking the agent was accepted")
	}
}
