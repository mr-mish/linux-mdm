// Package groups evaluates smart group criteria against a device's
// inventory. Criteria are rows in the style of Jamf Pro: each row has an
// and/or joiner, optional opening and closing brackets, an inventory field,
// an operator and a value. "and" binds tighter than "or", and brackets
// group rows.
package groups

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Criterion is one row of a smart group's criteria.
type Criterion struct {
	// AndOr joins this row to the previous one: "and" or "or". It is
	// ignored on the first row.
	AndOr    string `json:"and_or,omitempty"`
	Open     bool   `json:"open,omitempty"`
	Field    string `json:"field"`
	Operator string `json:"operator"`
	Value    string `json:"value"`
	Close    bool   `json:"close,omitempty"`
}

// Operators.
const (
	Is             = "is"
	IsNot          = "is not"
	Like           = "like"
	NotLike        = "not like"
	MatchesRegex   = "matches regex"
	NotMatchRegex  = "does not match regex"
	GreaterThan    = "greater than"
	LessThan       = "less than"
	Before         = "before"
	After          = "after"
	MoreThanDays   = "more than x days ago"
	LessThanDays   = "less than x days ago"
	maxCriteria    = 50
	maxValueLength = 1024
)

// Field types.
const (
	TypeString  = "string"
	TypeInteger = "integer"
	TypeDate    = "date"
	TypeBool    = "boolean"
)

// OperatorsFor lists the operators that make sense for a field type.
func OperatorsFor(typ string) []string {
	switch typ {
	case TypeInteger:
		return []string{Is, IsNot, GreaterThan, LessThan}
	case TypeDate:
		return []string{Before, After, MoreThanDays, LessThanDays}
	case TypeBool:
		return []string{Is, IsNot}
	}
	return []string{Is, IsNot, Like, NotLike, MatchesRegex, NotMatchRegex}
}

var allOperators = map[string]bool{
	Is: true, IsNot: true, Like: true, NotLike: true, MatchesRegex: true, NotMatchRegex: true,
	GreaterThan: true, LessThan: true, Before: true, After: true, MoreThanDays: true, LessThanDays: true,
}

var fieldRE = regexp.MustCompile(`^[a-z0-9_]+(\.[a-z0-9_-]+)+$`)

// Validate checks criteria: known operators, values the operator can use,
// regexes that compile and balanced brackets.
func Validate(cs []Criterion) error {
	if len(cs) > maxCriteria {
		return fmt.Errorf("at most %d criteria", maxCriteria)
	}
	depth := 0
	for i, c := range cs {
		row := fmt.Sprintf("criterion %d", i+1)
		if i > 0 && c.AndOr != "and" && c.AndOr != "or" {
			return fmt.Errorf("%s: and_or must be and or or", row)
		}
		if !fieldRE.MatchString(c.Field) {
			return fmt.Errorf("%s: field %q is not an inventory field (for example os.id or ea.department)", row, c.Field)
		}
		if !allOperators[c.Operator] {
			return fmt.Errorf("%s: unknown operator %q", row, c.Operator)
		}
		if len(c.Value) > maxValueLength {
			return fmt.Errorf("%s: value is too long", row)
		}
		switch c.Operator {
		case MatchesRegex, NotMatchRegex:
			if _, err := compile(c.Value); err != nil {
				return fmt.Errorf("%s: %v", row, err)
			}
		case GreaterThan, LessThan:
			if _, ok := number(c.Value); !ok {
				return fmt.Errorf("%s: %s needs a number", row, c.Operator)
			}
		case MoreThanDays, LessThanDays:
			if n, err := strconv.Atoi(strings.TrimSpace(c.Value)); err != nil || n < 0 {
				return fmt.Errorf("%s: %s needs a whole number of days", row, c.Operator)
			}
		case Before, After:
			if _, ok := parseDate(c.Value); !ok {
				return fmt.Errorf("%s: %s needs a date like 2026-12-31", row, c.Operator)
			}
		}
		if c.Open {
			depth++
		}
		if c.Close {
			depth--
			if depth < 0 {
				return fmt.Errorf("%s: closing bracket has no opening bracket", row)
			}
		}
	}
	if depth != 0 {
		return errors.New("brackets are not balanced")
	}
	return nil
}

// Inventory is a device's facts, keyed by field, as text. Missing fields
// read as empty.
type Inventory map[string]string

// Match reports whether the inventory satisfies the criteria. Empty
// criteria match no device, so a new smart group starts empty.
func Match(cs []Criterion, inv Inventory, now time.Time) (bool, error) {
	if len(cs) == 0 {
		return false, nil
	}
	if err := Validate(cs); err != nil {
		return false, err
	}
	var toks []token
	for i, c := range cs {
		if i > 0 {
			toks = append(toks, token{kind: c.AndOr})
		}
		if c.Open {
			toks = append(toks, token{kind: "("})
		}
		toks = append(toks, token{kind: "row", row: c})
		if c.Close {
			toks = append(toks, token{kind: ")"})
		}
	}
	p := &parser{toks: toks, inv: inv, now: now}
	return p.expr(), nil
}

type token struct {
	kind string // "and", "or", "(", ")", "row"
	row  Criterion
}

// parser evaluates rows with "and" above "or" and brackets for grouping:
//
//	expr   := term { "or" term }
//	term   := factor { "and" factor }
//	factor := "(" expr ")" | row
//
// A joiner written before an opening bracket ("and ( x") belongs outside
// it, which is how the rows read.
type parser struct {
	toks []token
	i    int
	inv  Inventory
	now  time.Time
}

func (p *parser) peek() string {
	if p.i < len(p.toks) {
		return p.toks[p.i].kind
	}
	return ""
}

func (p *parser) expr() bool {
	v := p.term()
	for p.peek() == "or" {
		p.i++
		r := p.term()
		v = v || r
	}
	return v
}

func (p *parser) term() bool {
	v := p.factor()
	for p.peek() == "and" {
		p.i++
		r := p.factor()
		v = v && r
	}
	return v
}

func (p *parser) factor() bool {
	switch p.peek() {
	case "(":
		p.i++
		v := p.expr()
		if p.peek() == ")" {
			p.i++
		}
		return v
	case "row":
		c := p.toks[p.i].row
		p.i++
		return eval(c, p.inv[c.Field], p.now)
	}
	return false
}

func eval(c Criterion, have string, now time.Time) bool {
	want := c.Value
	switch c.Operator {
	case Is:
		return strings.EqualFold(strings.TrimSpace(have), strings.TrimSpace(want))
	case IsNot:
		return !strings.EqualFold(strings.TrimSpace(have), strings.TrimSpace(want))
	case Like:
		return strings.Contains(strings.ToLower(have), strings.ToLower(want))
	case NotLike:
		return !strings.Contains(strings.ToLower(have), strings.ToLower(want))
	case MatchesRegex, NotMatchRegex:
		re, err := compile(want)
		if err != nil {
			return false
		}
		return re.MatchString(have) == (c.Operator == MatchesRegex)
	case GreaterThan, LessThan:
		h, ok1 := number(have)
		w, ok2 := number(want)
		if !ok1 || !ok2 {
			return false
		}
		if c.Operator == GreaterThan {
			return h > w
		}
		return h < w
	case Before, After:
		h, ok1 := parseDate(have)
		w, ok2 := parseDate(want)
		if !ok1 || !ok2 {
			return false
		}
		if c.Operator == Before {
			return h.Before(w)
		}
		return h.After(w)
	case MoreThanDays, LessThanDays:
		h, ok := parseDate(have)
		n, err := strconv.Atoi(strings.TrimSpace(want))
		if !ok || err != nil {
			return false
		}
		age := now.Sub(h)
		limit := time.Duration(n) * 24 * time.Hour
		if c.Operator == MoreThanDays {
			return age > limit
		}
		return age < limit
	}
	return false
}

func number(s string) (float64, bool) {
	f, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	return f, err == nil && !math.IsNaN(f)
}

var dateLayouts = []string{time.RFC3339Nano, "2006-01-02 15:04:05", "2006-01-02T15:04:05", "2006-01-02"}

func parseDate(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	for _, l := range dateLayouts {
		if t, err := time.Parse(l, s); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

var regexCache sync.Map

func compile(expr string) (*regexp.Regexp, error) {
	if v, ok := regexCache.Load(expr); ok {
		return v.(*regexp.Regexp), nil
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("regex %q does not compile: %v", expr, err)
	}
	regexCache.Store(expr, re)
	return re, nil
}
