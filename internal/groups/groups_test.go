package groups

import (
	"testing"
	"time"
)

var now = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func row(andOr, field, op, value string) Criterion {
	return Criterion{AndOr: andOr, Field: field, Operator: op, Value: value}
}

func TestOperators(t *testing.T) {
	inv := Inventory{
		"os.id":                "ubuntu",
		"os.version":           "24.04",
		"device.hostname":      "dev-laptop-07",
		"ea.ram_gb":            "16",
		"device.last_check_in": now.Add(-3 * 24 * time.Hour).Format(time.RFC3339),
		"firewall.active":      "true",
	}
	cases := []struct {
		c    Criterion
		want bool
	}{
		{row("", "os.id", Is, "Ubuntu"), true},
		{row("", "os.id", IsNot, "fedora"), true},
		{row("", "device.hostname", Like, "LAPTOP"), true},
		{row("", "device.hostname", NotLike, "kiosk"), true},
		{row("", "device.hostname", MatchesRegex, `^dev-.*-\d+$`), true},
		{row("", "device.hostname", NotMatchRegex, `^dev-`), false},
		{row("", "ea.ram_gb", GreaterThan, "8"), true},
		{row("", "ea.ram_gb", LessThan, "8"), false},
		{row("", "os.version", GreaterThan, "22.04"), true},
		{row("", "device.last_check_in", MoreThanDays, "2"), true},
		{row("", "device.last_check_in", LessThanDays, "2"), false},
		{row("", "device.last_check_in", Before, "2026-12-01"), true},
		{row("", "device.last_check_in", After, "2026-12-01"), false},
		{row("", "firewall.active", Is, "true"), true},
		{row("", "missing.field", Is, ""), true},
		{row("", "missing.field", GreaterThan, "1"), false},
	}
	for _, tc := range cases {
		got, err := Match([]Criterion{tc.c}, inv, now)
		if err != nil {
			t.Fatalf("%+v: %v", tc.c, err)
		}
		if got != tc.want {
			t.Errorf("%s %s %q: got %v, want %v", tc.c.Field, tc.c.Operator, tc.c.Value, got, tc.want)
		}
	}
}

func TestPrecedenceAndBrackets(t *testing.T) {
	inv := Inventory{"os.id": "fedora", "os.arch": "arm64", "ea.team": "qa"}
	// os.id is ubuntu or os.id is fedora and os.arch is amd64
	// = ubuntu or (fedora and amd64) = false
	noBrackets := []Criterion{
		row("", "os.id", Is, "ubuntu"),
		row("or", "os.id", Is, "fedora"),
		row("and", "os.arch", Is, "amd64"),
	}
	if ok, _ := Match(noBrackets, inv, now); ok {
		t.Fatal("and must bind tighter than or")
	}
	// (ubuntu or fedora) and arm64 = true
	brackets := []Criterion{
		{Open: true, Field: "os.id", Operator: Is, Value: "ubuntu"},
		{AndOr: "or", Field: "os.id", Operator: Is, Value: "fedora", Close: true},
		row("and", "os.arch", Is, "arm64"),
	}
	if ok, err := Match(brackets, inv, now); err != nil || !ok {
		t.Fatalf("brackets: %v %v", ok, err)
	}
	// team is dev and (ubuntu or fedora) = false
	trailing := []Criterion{
		row("", "ea.team", Is, "dev"),
		{AndOr: "and", Open: true, Field: "os.id", Operator: Is, Value: "ubuntu"},
		{AndOr: "or", Field: "os.id", Operator: Is, Value: "fedora", Close: true},
	}
	if ok, _ := Match(trailing, inv, now); ok {
		t.Fatal("joiner before a bracket must apply to the whole bracket")
	}
	if ok, _ := Match(nil, inv, now); ok {
		t.Fatal("empty criteria must match nothing")
	}
}

func TestValidate(t *testing.T) {
	bad := [][]Criterion{
		{row("", "os.id", "equals", "x")},
		{row("", "OS ID", Is, "x")},
		{row("", "os.id", Is, "x"), row("xor", "os.id", Is, "y")},
		{row("", "ea.ram", GreaterThan, "lots")},
		{row("", "device.last_check_in", MoreThanDays, "-1")},
		{row("", "device.last_check_in", Before, "yesterday")},
		{row("", "device.hostname", MatchesRegex, "(")},
		{{Open: true, Field: "os.id", Operator: Is, Value: "x"}},
		{{Close: true, Field: "os.id", Operator: Is, Value: "x"}},
	}
	for _, cs := range bad {
		if err := Validate(cs); err == nil {
			t.Errorf("accepted %+v", cs)
		}
	}
}
