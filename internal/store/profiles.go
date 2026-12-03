package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
)

// Enforcement levels.
const (
	EnforceReport    = "report"
	EnforceRemediate = "remediate"
)

// AssignAll is the assignment target that matches every device.
const AssignAll = "all"

// ErrIdentifierOwned is returned when a declaration identifier already
// belongs to a different profile.
var ErrIdentifierOwned = errors.New("declaration identifier belongs to another profile")

// Profile is a named set of declarations with an enforcement level.
type Profile struct {
	Name         string                    `json:"name"`
	Enforcement  string                    `json:"enforcement"`
	Declarations []declaration.Declaration `json:"declarations"`
	Targets      []string                  `json:"targets"`
	Exclusions   []string                  `json:"exclusions"`
	UpdatedAt    time.Time                 `json:"updated_at"`
}

// AssignedDeclaration is a declaration that applies to a device, with the
// enforcement level of the profile it came from.
type AssignedDeclaration struct {
	declaration.Declaration
	Profile     string `json:"profile"`
	Enforcement string `json:"enforcement"`
}

// DeclarationStatus is a device's report on one declaration.
type DeclarationStatus struct {
	Identifier string    `json:"identifier"`
	Version    uint64    `json:"version"`
	State      string    `json:"state"`
	Reason     string    `json:"reason,omitempty"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// StatusItem is one inventory fact reported by a device.
type StatusItem struct {
	Key       string          `json:"key"`
	Value     json.RawMessage `json:"value"`
	UpdatedAt time.Time       `json:"updated_at"`
}

// assignVersions sets Version and ServerToken on each incoming
// declaration: unchanged content keeps its version, changed or new content
// gets the next version after the highest one ever issued.
func assignVersions(incoming []declaration.Declaration, current map[string]declaration.Declaration, highest map[string]uint64) error {
	for i := range incoming {
		d := &incoming[i]
		if cur, ok := current[d.Identifier]; ok && cur.Type == d.Type && jsonEqual(cur.Payload, d.Payload) {
			d.Version = cur.Version
		} else {
			d.Version = highest[d.Identifier] + 1
		}
		if err := d.Validate(); err != nil {
			return err
		}
		tok, err := d.ComputeServerToken()
		if err != nil {
			return err
		}
		d.ServerToken = tok
	}
	return nil
}

func jsonEqual(a, b json.RawMessage) bool {
	ca, err1 := declaration.Canonical(a)
	cb, err2 := declaration.Canonical(b)
	return err1 == nil && err2 == nil && bytes.Equal(ca, cb)
}
