// Package declaration defines the declarative device-management model:
// configurations, activations, assets and management declarations, each
// with a stable identifier, a per-declaration version and a server token.
package declaration

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
)

// Type is the kind of declaration.
type Type string

const (
	TypeConfiguration Type = "configuration"
	TypeActivation    Type = "activation"
	TypeAsset         Type = "asset"
	TypeManagement    Type = "management"
)

// Valid reports whether t is a known declaration type.
func (t Type) Valid() bool {
	switch t {
	case TypeConfiguration, TypeActivation, TypeAsset, TypeManagement:
		return true
	}
	return false
}

// Declaration is one unit of desired state.
//
// Version is monotonic per Identifier: a device never accepts a lower
// version of a declaration than one it has already applied. This keeps
// replay protection working during staged rollouts, where devices may be
// on different bundle versions at the same time.
type Declaration struct {
	Identifier  string          `json:"identifier"`
	Type        Type            `json:"type"`
	Version     uint64          `json:"version"`
	Payload     json.RawMessage `json:"payload"`
	ServerToken string          `json:"server_token,omitempty"`
}

var identifierRE = regexp.MustCompile(`^[a-z0-9]+(\.[a-z0-9][a-z0-9-]*)+$`)

// Validate checks the declaration's structure. It does not check the
// payload against a per-domain schema; plugins do that.
func (d *Declaration) Validate() error {
	if !identifierRE.MatchString(d.Identifier) {
		return fmt.Errorf("identifier %q must be reverse-DNS style, e.g. com.example.config.firewall", d.Identifier)
	}
	if !d.Type.Valid() {
		return fmt.Errorf("unknown declaration type %q", d.Type)
	}
	if d.Version == 0 {
		return errors.New("version must be at least 1")
	}
	var obj map[string]any
	if err := json.Unmarshal(d.Payload, &obj); err != nil {
		return fmt.Errorf("payload must be a JSON object: %w", err)
	}
	return nil
}

// Canonical returns a JSON value with sorted object keys and no
// insignificant whitespace, preserving number text. Storage layers such
// as Postgres jsonb reorder keys, so tokens must not depend on key order.
func Canonical(raw json.RawMessage) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return json.Marshal(v) // encoding/json sorts map keys
}

// ComputeServerToken returns a token that changes whenever the
// declaration's identity, version or content changes, and not when only
// key order or whitespace changes.
func (d *Declaration) ComputeServerToken() (string, error) {
	canon, err := Canonical(d.Payload)
	if err != nil {
		return "", fmt.Errorf("canonicalize payload: %w", err)
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%d\x00", d.Type, d.Identifier, d.Version)
	h.Write(canon)
	return hex.EncodeToString(h.Sum(nil))[:32], nil
}

// Ref is a declaration's entry in a manifest.
type Ref struct {
	Identifier  string `json:"identifier"`
	Type        Type   `json:"type"`
	Version     uint64 `json:"version"`
	ServerToken string `json:"server_token"`
}

// Manifest lists the declarations that apply to one device.
type Manifest struct {
	TenantID     string `json:"tenant_id"`
	DeviceID     string `json:"device_id"`
	IssuedAt     int64  `json:"issued_at"`
	Declarations []Ref  `json:"declarations"`
}

// ErrRollback is returned when a manifest would move a declaration to a
// lower version than the device has already seen.
var ErrRollback = errors.New("declaration version rollback")

// CheckVersions compares a manifest against the highest versions a
// device has seen per identifier. It returns ErrRollback (wrapped) if any
// declaration goes backwards.
func CheckVersions(seen map[string]uint64, m *Manifest) error {
	for _, r := range m.Declarations {
		if prev, ok := seen[r.Identifier]; ok && r.Version < prev {
			return fmt.Errorf("%w: %s version %d < %d", ErrRollback, r.Identifier, r.Version, prev)
		}
	}
	return nil
}
