package version

import "testing"

func TestOutdated(t *testing.T) {
	cases := []struct {
		have, want string
		out        bool
	}{
		{"0.7.0", "0.8.0", true},
		{"0.8.0", "0.8.0", false},
		{"0.9.0", "0.8.0", false},
		{"0.10.0", "0.9.1", false},
		{"0.9.1", "0.10.0", true},
		{"dev", "0.8.0", true},
		{"", "0.8.0", true},
		{"0.7.0", "", false},
		{"0.7.0", "dev", false},
		{"0.8.0", "0.8.0-1", true},
	}
	for _, c := range cases {
		if got := Outdated(c.have, c.want); got != c.out {
			t.Errorf("Outdated(%q, %q) = %v, want %v", c.have, c.want, got, c.out)
		}
	}
}
