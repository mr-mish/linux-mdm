// Package catalog describes the settings of every configuration domain:
// field types, labels, help, limits and a recommended starting value. The
// server checks profiles against it and publishes it to the console, which
// renders a form for each domain from the same description.
package catalog

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
)

// Field types.
const (
	Bool   = "bool"   // true/false; Tristate adds "not managed"
	Int    = "int"    // whole number within Min..Max
	String = "string" // one line; Pattern or Options restrict it
	Text   = "text"   // several lines
	List   = "list"   // list of strings; Pattern applies to each item
	Map    = "map"    // string keys to string values; Pattern applies to keys
	Object = "object" // nested Fields
	Rows   = "rows"   // list of objects, each with the nested Fields
)

// Option is one allowed value of a String field.
type Option struct {
	Value string `json:"value"`
	Label string `json:"label"`
}

// Field describes one setting.
type Field struct {
	Key   string `json:"key"`
	Type  string `json:"type"`
	Label string `json:"label"`
	Help  string `json:"help,omitempty"`
	// Tristate marks a Bool whose false value is an instruction (for
	// example "turn X off"), so leaving it out is different from false.
	Tristate bool     `json:"tristate,omitempty"`
	Min      *int64   `json:"min,omitempty"`
	Max      *int64   `json:"max,omitempty"`
	Unit     string   `json:"unit,omitempty"`
	Options  []Option `json:"options,omitempty"`
	Pattern  string   `json:"pattern,omitempty"`
	// PatternHelp explains Pattern in words, for error messages.
	PatternHelp string   `json:"pattern_help,omitempty"`
	Placeholder string   `json:"placeholder,omitempty"`
	Suggestions []string `json:"suggestions,omitempty"`
	Fields      []Field  `json:"fields,omitempty"`
	Required    bool     `json:"required,omitempty"`
	// Advanced fields are folded away in the console.
	Advanced bool `json:"advanced,omitempty"`
}

// Domain describes one configuration domain.
type Domain struct {
	Domain   string `json:"domain"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Summary  string `json:"summary"`
	// Platforms says where the domain works, in words.
	Platforms string `json:"platforms,omitempty"`
	// OnRetire says what happens to the setting when a device is retired.
	OnRetire string  `json:"on_retire,omitempty"`
	Fields   []Field `json:"fields"`
	// Recommended is the starting value when an admin adds the domain.
	Recommended map[string]any `json:"recommended"`
}

// Categories in display order.
var Categories = []string{"Network", "Peripherals", "Desktop", "Accounts and login", "System hardening", "Software", "Compliance", "Custom"}

// I is a helper for Min/Max.
func I(v int64) *int64 { return &v }

// Validate checks settings against the domain's fields: no unknown keys,
// the right types, values within limits and required fields present.
func (d *Domain) Validate(settings json.RawMessage) error {
	if len(bytes.TrimSpace(settings)) == 0 {
		settings = json.RawMessage(`{}`)
	}
	dec := json.NewDecoder(bytes.NewReader(settings))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("settings are not valid JSON: %w", err)
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return fmt.Errorf("settings must be an object")
	}
	return validateObject("", d.Fields, obj)
}

func validateObject(prefix string, fields []Field, obj map[string]any) error {
	byKey := map[string]*Field{}
	for i := range fields {
		byKey[fields[i].Key] = &fields[i]
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		f, ok := byKey[k]
		if !ok {
			known := make([]string, 0, len(fields))
			for _, f := range fields {
				known = append(known, f.Key)
			}
			return fmt.Errorf("unknown setting %q (known: %s)", prefix+k, strings.Join(known, ", "))
		}
		if obj[k] == nil {
			continue
		}
		if err := validateField(prefix+k, f, obj[k]); err != nil {
			return err
		}
	}
	for _, f := range fields {
		if f.Required && obj[f.Key] == nil {
			return fmt.Errorf("%s is required", prefix+f.Key)
		}
	}
	return nil
}

func validateField(path string, f *Field, v any) error {
	switch f.Type {
	case Bool:
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("%s must be true or false", path)
		}
	case Int:
		n, ok := v.(json.Number)
		if !ok {
			return fmt.Errorf("%s must be a number", path)
		}
		i, err := n.Int64()
		if err != nil {
			return fmt.Errorf("%s must be a whole number", path)
		}
		if f.Min != nil && i < *f.Min || f.Max != nil && i > *f.Max {
			return fmt.Errorf("%s must be between %s and %s", path, bound(f.Min, "any"), bound(f.Max, "any"))
		}
	case String, Text:
		s, ok := v.(string)
		if !ok {
			return fmt.Errorf("%s must be text", path)
		}
		if f.Required && strings.TrimSpace(s) == "" {
			return fmt.Errorf("%s must not be empty", path)
		}
		if len(f.Options) > 0 {
			var vals []string
			for _, o := range f.Options {
				if o.Value == s {
					return nil
				}
				vals = append(vals, o.Value)
			}
			return fmt.Errorf("%s must be one of %s", path, strings.Join(vals, ", "))
		}
		if err := match(path, f, s); err != nil {
			return err
		}
		if f.Type == String && strings.ContainsAny(s, "\n\r") {
			return fmt.Errorf("%s must be a single line", path)
		}
	case List:
		items, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s must be a list", path)
		}
		for i, it := range items {
			s, ok := it.(string)
			if !ok {
				return fmt.Errorf("%s[%d] must be text", path, i)
			}
			if err := match(fmt.Sprintf("%s[%d]", path, i), f, s); err != nil {
				return err
			}
		}
	case Map:
		m, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be a set of key: value pairs", path)
		}
		for k, val := range m {
			if err := match(path+" key", f, k); err != nil {
				return err
			}
			switch val.(type) {
			case string, json.Number:
			default:
				return fmt.Errorf("%s.%s must be text or a number", path, k)
			}
		}
	case Object:
		m, ok := v.(map[string]any)
		if !ok {
			return fmt.Errorf("%s must be an object", path)
		}
		return validateObject(path+".", f.Fields, m)
	case Rows:
		items, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s must be a list", path)
		}
		if f.Max != nil && int64(len(items)) > *f.Max {
			return fmt.Errorf("%s can have at most %d entries", path, *f.Max)
		}
		for i, it := range items {
			m, ok := it.(map[string]any)
			if !ok {
				return fmt.Errorf("%s[%d] must be an object", path, i)
			}
			if err := validateObject(fmt.Sprintf("%s[%d].", path, i), f.Fields, m); err != nil {
				return err
			}
		}
	default:
		return fmt.Errorf("%s: unknown field type %q", path, f.Type)
	}
	return nil
}

var patterns sync.Map // pattern -> *regexp.Regexp

func match(path string, f *Field, s string) error {
	if f.Pattern == "" {
		return nil
	}
	v, ok := patterns.Load(f.Pattern)
	if !ok {
		v, _ = patterns.LoadOrStore(f.Pattern, regexp.MustCompile("^(?:"+f.Pattern+")$"))
	}
	re := v.(*regexp.Regexp)
	if re.MatchString(s) {
		return nil
	}
	if f.PatternHelp != "" {
		return fmt.Errorf("%s: %q is not valid: %s", path, s, f.PatternHelp)
	}
	return fmt.Errorf("%s: %q is not valid", path, s)
}

func bound(p *int64, none string) string {
	if p == nil {
		return none
	}
	return fmt.Sprint(*p)
}
