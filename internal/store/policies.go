package store

import (
	"bytes"
	"encoding/json"
	"slices"
	"time"

	"github.com/mr-mish/linux-mdm/internal/protocol"
)

// Script is an entry in the script library. Policies run scripts with
// Jamf-style arguments: $1 is "/", $2 the hostname, $3 the user, and $4 to
// $11 the policy's values.
type Script struct {
	Name     string `json:"name"`
	Category string `json:"category"`
	Notes    string `json:"notes"`
	Body     string `json:"body"`
	// Parameters are the labels of $4 to $11 (up to eight).
	Parameters     []string `json:"parameters"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	// OSIDs limits the script to these os.id values; empty means any.
	OSIDs     []string  `json:"os_ids"`
	UpdatedAt time.Time `json:"updated_at"`
}

// PolicyScriptRef is a script a policy runs, with its values.
type PolicyScriptRef struct {
	Name       string   `json:"name"`
	Priority   string   `json:"priority"`
	Parameters []string `json:"parameters,omitempty"`
}

// PolicySpec is what a policy does when it runs.
type PolicySpec struct {
	Packages    []protocol.PolicyPackages `json:"packages,omitempty"`
	Scripts     []PolicyScriptRef         `json:"scripts,omitempty"`
	Files       *protocol.PolicyFiles     `json:"files,omitempty"`
	Maintenance *protocol.PolicyMaint     `json:"maintenance,omitempty"`
}

// Policy is work devices run on triggers, as often as its frequency
// allows, scoped like a profile.
type Policy struct {
	Name        string     `json:"name"`
	Enabled     bool       `json:"enabled"`
	Category    string     `json:"category"`
	Triggers    []string   `json:"triggers"`
	CustomEvent string     `json:"custom_event"`
	Frequency   string     `json:"frequency"`
	Targets     []string   `json:"targets"`
	Exclusions  []string   `json:"exclusions"`
	Spec        PolicySpec `json:"spec"`
	// Retry and Limits say when a failed policy runs again, and when and
	// where it may run at all.
	Retry  *protocol.PolicyRetry  `json:"retry,omitempty"`
	Limits *protocol.PolicyLimits `json:"limits,omitempty"`
	// SelfService offers the policy in Self Service.
	SelfService *protocol.SelfService `json:"self_service,omitempty"`
	// UserInteraction prompts the user before and after a run.
	UserInteraction *protocol.PolicyUserInteraction `json:"user_interaction,omitempty"`
	// Version goes up whenever the policy changes, and never goes back,
	// even if the policy is deleted and created again.
	Version   uint64    `json:"version"`
	UpdatedAt time.Time `json:"updated_at"`
}

// content is the policy without its bookkeeping, to tell real changes.
func (p *Policy) content() []byte {
	c := *p
	c.Version, c.UpdatedAt = 0, time.Time{}
	b, _ := json.Marshal(c)
	return b
}

// nextVersion returns the version for p given the stored policy, if any.
func nextVersion(p, old *Policy, now time.Time) uint64 {
	if old != nil && bytes.Equal(p.content(), old.content()) {
		return old.Version
	}
	v := uint64(now.Unix())
	if old != nil && old.Version >= v {
		v = old.Version + 1
	}
	return v
}

// PolicyRun is one run of a policy on a device.
type PolicyRun struct {
	ID         int64     `json:"id"`
	DeviceID   string    `json:"device_id"`
	Policy     string    `json:"policy"`
	Version    uint64    `json:"version"`
	Trigger    string    `json:"trigger"`
	User       string    `json:"user,omitempty"`
	Status     string    `json:"status"`
	Output     string    `json:"output"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at"`
}

// RunFilter selects policy runs. Empty fields match everything.
type RunFilter struct {
	DeviceID string
	Policy   string
	// Limit caps the result (newest first); 0 means 200.
	Limit int
}

func (f RunFilter) limit() int {
	if f.Limit <= 0 {
		return 200
	}
	return f.Limit
}

func cloneScript(s *Script) Script {
	c := *s
	c.Parameters = slices.Clone(s.Parameters)
	c.OSIDs = slices.Clone(s.OSIDs)
	return c
}

func clonePolicy(p *Policy) Policy {
	var c Policy
	b, _ := json.Marshal(p)
	_ = json.Unmarshal(b, &c)
	return c
}
