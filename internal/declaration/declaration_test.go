package declaration

import (
	"encoding/json"
	"errors"
	"testing"
)

func valid() Declaration {
	return Declaration{
		Identifier: "com.linuxmdm.config.security.firewall",
		Type:       TypeConfiguration,
		Version:    1,
		Payload:    json.RawMessage(`{"enabled": true}`),
	}
}

func TestValidate(t *testing.T) {
	d := valid()
	if err := d.Validate(); err != nil {
		t.Fatalf("valid declaration rejected: %v", err)
	}
	cases := map[string]func(*Declaration){
		"bad identifier": func(d *Declaration) { d.Identifier = "Firewall" },
		"bad type":       func(d *Declaration) { d.Type = "script" },
		"zero version":   func(d *Declaration) { d.Version = 0 },
		"array payload":  func(d *Declaration) { d.Payload = json.RawMessage(`[1]`) },
	}
	for name, mutate := range cases {
		d := valid()
		mutate(&d)
		if err := d.Validate(); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestServerTokenChangesWithContentNotWhitespace(t *testing.T) {
	a := valid()
	b := valid()
	b.Payload = json.RawMessage("{ \"enabled\" :\n true }")
	ta, _ := a.ComputeServerToken()
	tb, _ := b.ComputeServerToken()
	if ta != tb {
		t.Fatal("whitespace changed server token")
	}
	// Key order must not matter (Postgres jsonb reorders keys).
	a.Payload = json.RawMessage(`{"settings":{"enabled":true,"allow":["22/tcp"],"default_incoming":"deny"},"domain":"security.firewall"}`)
	b.Payload = json.RawMessage(`{"domain": "security.firewall", "settings": {"allow": ["22/tcp"], "enabled": true, "default_incoming": "deny"}}`)
	ta, _ = a.ComputeServerToken()
	tb, _ = b.ComputeServerToken()
	if ta != tb {
		t.Fatal("key order changed server token")
	}
	a = valid()
	ta, _ = a.ComputeServerToken()
	b.Payload = json.RawMessage(`{"enabled": false}`)
	tb, _ = b.ComputeServerToken()
	if ta == tb {
		t.Fatal("content change did not change server token")
	}
	c := valid()
	c.Version = 2
	tc, _ := c.ComputeServerToken()
	if ta == tc {
		t.Fatal("version change did not change server token")
	}
}

func TestCheckVersionsPerDeclaration(t *testing.T) {
	seen := map[string]uint64{"com.x.a": 5, "com.x.b": 2}
	ok := &Manifest{Declarations: []Ref{{Identifier: "com.x.a", Version: 5}, {Identifier: "com.x.b", Version: 3}, {Identifier: "com.x.c", Version: 1}}}
	if err := CheckVersions(seen, ok); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	bad := &Manifest{Declarations: []Ref{{Identifier: "com.x.a", Version: 4}}}
	if err := CheckVersions(seen, bad); !errors.Is(err, ErrRollback) {
		t.Fatalf("expected rollback error, got %v", err)
	}
}
