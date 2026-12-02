// Package kvfile edits "key value" and "key = value" configuration files
// (login.defs, pwquality.conf, faillock.conf) that the agent shares with
// the distro: managed keys live in one marked block at the end, and other
// uncommented lines for the same keys are commented out.
package kvfile

import (
	"strings"
)

const (
	begin = "# BEGIN linux-mdm (managed; changes are reverted)"
	end   = "# END linux-mdm"
	off   = "  # overridden by linux-mdm"
)

// Pair is one key and its value. An empty value writes the key alone
// (a flag, as in faillock.conf's even_deny_root).
type Pair struct{ Key, Value string }

// Style is how a line is written.
type Style int

const (
	Space  Style = iota // KEY<tab>VALUE (login.defs)
	Equals              // key = value (pwquality.conf, faillock.conf)
)

func key(line string) string {
	l := strings.TrimSpace(line)
	if l == "" || strings.HasPrefix(l, "#") {
		return ""
	}
	k, _, _ := strings.Cut(l, "=")
	f := strings.Fields(k)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// Set returns content with exactly the given managed pairs.
func Set(content string, style Style, pairs []Pair) string {
	managed := map[string]bool{}
	for _, p := range pairs {
		managed[p.Key] = true
	}
	var out []string
	inBlock := false
	for _, line := range strings.Split(strings.TrimRight(content, "\n"), "\n") {
		switch {
		case strings.TrimSpace(line) == begin:
			inBlock = true
			continue
		case inBlock && strings.TrimSpace(line) == end:
			inBlock = false
			continue
		case inBlock:
			continue
		}
		if k := key(line); k != "" && managed[k] {
			line = "# " + line + off
		}
		out = append(out, line)
	}
	for len(out) > 0 && strings.TrimSpace(out[len(out)-1]) == "" {
		out = out[:len(out)-1]
	}
	if len(pairs) > 0 {
		if len(out) > 0 {
			out = append(out, "")
		}
		out = append(out, begin)
		for _, p := range pairs {
			switch {
			case p.Value == "":
				out = append(out, p.Key)
			case style == Equals:
				out = append(out, p.Key+" = "+p.Value)
			default:
				out = append(out, p.Key+"\t"+p.Value)
			}
		}
		out = append(out, end)
	}
	if len(out) == 0 {
		return ""
	}
	return strings.Join(out, "\n") + "\n"
}

// Get returns the last uncommented value of key.
func Get(content, k string) (string, bool) {
	val, found := "", false
	for _, line := range strings.Split(content, "\n") {
		if key(line) != k {
			continue
		}
		l := strings.TrimSpace(line)
		rest := strings.TrimSpace(strings.TrimPrefix(l, k))
		rest = strings.TrimSpace(strings.TrimPrefix(rest, "="))
		val, found = rest, true
	}
	return val, found
}
