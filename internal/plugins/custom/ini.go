package custom

import "strings"

// INI and key file editing that keeps everything else in the file as it
// is: comments, other keys, ordering. Section "" is the part before the
// first [section] header, for plain KEY=VALUE files.

func lines(content string) []string {
	if content == "" {
		return nil
	}
	return strings.Split(strings.TrimSuffix(content, "\n"), "\n")
}

func join(ls []string) string {
	if len(ls) == 0 {
		return ""
	}
	return strings.Join(ls, "\n") + "\n"
}

func header(line string) (string, bool) {
	t := strings.TrimSpace(line)
	if len(t) >= 2 && t[0] == '[' && t[len(t)-1] == ']' {
		return strings.TrimSpace(t[1 : len(t)-1]), true
	}
	return "", false
}

// keyOf returns the key and value of a KEY=VALUE line.
func keyOf(line string) (string, string, bool) {
	t := strings.TrimSpace(line)
	if t == "" || t[0] == '#' || t[0] == ';' {
		return "", "", false
	}
	k, v, ok := strings.Cut(t, "=")
	if !ok {
		return "", "", false
	}
	return strings.TrimSpace(k), strings.TrimSpace(v), true
}

// getKey returns the key's value. The last occurrence wins, as in most
// parsers.
func getKey(content, section, key string) (string, bool) {
	cur, val, found := "", "", false
	for _, l := range lines(content) {
		if s, ok := header(l); ok {
			cur = s
			continue
		}
		if k, v, ok := keyOf(l); ok && cur == section && k == key {
			val, found = v, true
		}
	}
	return val, found
}

// setKey sets the key, replacing every occurrence in the section, or adds
// it at the end of the section, adding the section if it's missing.
func setKey(content, section, key, value string) string {
	ls := lines(content)
	line := key + "=" + value
	cur, found, inSection := "", false, section == ""
	end := -1 // index after the section's last non-blank line
	if section == "" {
		end = 0
	}
	for i, l := range ls {
		if s, ok := header(l); ok {
			cur = s
			if s == section {
				inSection, end = true, i+1
			}
			continue
		}
		if cur != section {
			continue
		}
		if k, _, ok := keyOf(l); ok && k == key {
			ls[i] = line
			found = true
		}
		if strings.TrimSpace(l) != "" {
			end = i + 1
		}
	}
	if found {
		return join(ls)
	}
	if !inSection {
		if len(ls) > 0 && strings.TrimSpace(ls[len(ls)-1]) != "" {
			ls = append(ls, "")
		}
		return join(append(ls, "["+section+"]", line))
	}
	if section == "" {
		// Before the first header, after any keys or comments at the top.
		end = 0
		for i, l := range ls {
			if _, ok := header(l); ok {
				break
			}
			if strings.TrimSpace(l) != "" {
				end = i + 1
			}
		}
	}
	out := append([]string{}, ls[:end]...)
	out = append(out, line)
	return join(append(out, ls[end:]...))
}

// delKey removes every occurrence of the key in the section.
func delKey(content, section, key string) string {
	var out []string
	cur := ""
	for _, l := range lines(content) {
		if s, ok := header(l); ok {
			cur = s
		} else if k, _, ok := keyOf(l); ok && cur == section && k == key {
			continue
		}
		out = append(out, l)
	}
	return join(out)
}
