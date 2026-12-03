package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mr-mish/linux-mdm/internal/plugins/registry"
)

func TestExampleProfilesParseAndRoundTrip(t *testing.T) {
	files, _ := filepath.Glob("../../examples/*.yaml")
	if len(files) < 2 {
		t.Fatalf("examples: %v", files)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		pf, err := ParseProfileYAML(b, registry.Validate)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		out, err := RenderProfileYAML(pf)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ParseProfileYAML(out, registry.Validate)
		if err != nil {
			t.Fatalf("%s: rendered file doesn't parse: %v\n%s", f, err, out)
		}
		if len(again.Declarations) != len(pf.Declarations) {
			t.Fatalf("%s: lost declarations", f)
		}
		for i := range pf.Declarations {
			a, _ := json.Marshal(pf.Declarations[i])
			b, _ := json.Marshal(again.Declarations[i])
			// Identifiers that match the default are left out of the file.
			if pf.Declarations[i].Identifier == DefaultIdentifier(pf.Name, pf.Declarations[i].Domain) {
				again.Declarations[i].Identifier = pf.Declarations[i].Identifier
				b, _ = json.Marshal(again.Declarations[i])
			}
			if string(a) != string(b) {
				t.Errorf("%s: round trip changed\n%s\n%s", f, a, b)
			}
		}
	}
}

func TestRenderOrdersByCatalogAndComments(t *testing.T) {
	pf := &ProfileFile{Name: "x", Enforcement: "report", AssignTo: []string{"all"}, Declarations: []ConfigDeclaration{
		{Domain: "security.lockout", Settings: json.RawMessage(`{"include_root":false,"max_attempts":5}`)},
		{Domain: "system.banner", Settings: json.RawMessage(`{"message":"line one\nline two","console":true}`)},
	}}
	out, err := RenderProfileYAML(pf)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"# Login lockout", "max_attempts: 5\n      include_root: false", "message: |-\n        line one\n        line two", "assign_to: [all]"} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
}

func TestParseErrorsNameTheLine(t *testing.T) {
	cases := map[string]string{
		"name: x\ndeclarations:\n  - domain: security.lockout\n    settings: {max_attempts: 99}\n": "line 3 (security.lockout): max_attempts must be between 1 and 20",
		"name: x\nbogus: 1\n": "field bogus not found",
		"name: X\n":           "lower-case",
		"name: x\ndeclarations:\n  - domain: no.such\n": "unknown domain",
		"name: x\nenforcement: maybe\n":                 "enforcement must be report or remediate",
		"name: x\ndeclarations:\n  - settings: {}\n":    "domain is required",
		"name: x\nassign_to: {a: b}\n":                  "assign_to must be all, group:NAME, a device",
		"name: x\ndeclarations:\n - domain: system.updates\n   settings: {automatic_security_updates: true}\n - domain: system.updates\n": "appears twice",
	}
	for in, want := range cases {
		_, err := ParseProfileYAML([]byte(in), registry.Validate)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: got %v, want %q", in, err, want)
		}
	}
}
