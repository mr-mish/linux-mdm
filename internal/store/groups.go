package store

import (
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/groups"
)

// GroupPrefix marks a scope entry that names a device group.
const GroupPrefix = "group:"

// GroupTarget returns the scope entry for a group.
func GroupTarget(name string) string { return GroupPrefix + name }

// GroupName returns the group a scope entry names, if it names one.
func GroupName(target string) (string, bool) {
	return strings.CutPrefix(target, GroupPrefix)
}

// Scope says which devices a profile applies to: every device matched by
// a target and not matched by an exclusion. Entries are "all", device IDs
// or "group:<name>".
type Scope struct {
	Targets    []string `json:"targets"`
	Exclusions []string `json:"exclusions"`
}

// Group is a set of devices. Static groups list members by hand; smart
// groups compute them from Criteria.
type Group struct {
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Smart       bool               `json:"smart"`
	Criteria    []groups.Criterion `json:"criteria"`
	// Members are device IDs. For a smart group they are computed by the
	// server and ignored on write.
	Members   []string  `json:"members"`
	UpdatedAt time.Time `json:"updated_at"`
}

// Extension attribute data and input types.
const (
	AttrString  = "string"
	AttrInteger = "integer"
	AttrDate    = "date"

	InputScript = "script"
	InputText   = "text"
	InputPopup  = "popup"
)

// AttributePrefix starts the status item key of an extension attribute.
const AttributePrefix = "ea."

// Attribute is an extension attribute: an admin-defined inventory field.
type Attribute struct {
	Name        string    `json:"name"`
	Description string    `json:"description"`
	DataType    string    `json:"data_type"`
	InputType   string    `json:"input_type"`
	Script      string    `json:"script,omitempty"`
	Choices     []string  `json:"choices,omitempty"`
	Enabled     bool      `json:"enabled"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// Key is the inventory field (status item key) holding the value.
func (a *Attribute) Key() string { return AttributePrefix + a.Name }
