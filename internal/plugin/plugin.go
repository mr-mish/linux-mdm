// Package plugin defines payload plugins: the agent's adapters that check
// and apply one configuration domain (firewall, SSH, ...) on the host.
package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// State is the outcome of checking or applying a declaration.
type State string

const (
	OK          State = "ok"
	Drifted     State = "drifted"
	Failed      State = "failed"
	Unsupported State = "unsupported"
)

// Result is a plugin's verdict.
type Result struct {
	State  State
	Reason string
}

func Ok() Result { return Result{State: OK} }
func Drift(format string, a ...any) Result {
	return Result{State: Drifted, Reason: fmt.Sprintf(format, a...)}
}
func Fail(format string, a ...any) Result {
	return Result{State: Failed, Reason: fmt.Sprintf(format, a...)}
}
func NotSupported(format string, a ...any) Result {
	return Result{State: Unsupported, Reason: fmt.Sprintf(format, a...)}
}

// Plugin manages one configuration domain.
type Plugin interface {
	// Domain is the configuration domain, e.g. "security.firewall".
	Domain() string
	// Check compares the host with the desired settings without changing anything.
	Check(ctx context.Context, settings json.RawMessage) Result
	// Apply makes the host match the settings. It must be idempotent and
	// leave the host unchanged if it fails.
	Apply(ctx context.Context, settings json.RawMessage) Result
	// StatusItems reports inventory facts owned by this plugin.
	StatusItems(ctx context.Context) map[string]any
}

// ConfigPayload is the payload of a configuration declaration.
type ConfigPayload struct {
	Domain   string          `json:"domain"`
	Settings json.RawMessage `json:"settings"`
}

// ParseConfig decodes a configuration payload.
func ParseConfig(raw json.RawMessage) (ConfigPayload, error) {
	var c ConfigPayload
	if err := json.Unmarshal(raw, &c); err != nil {
		return c, err
	}
	if c.Domain == "" {
		return c, errors.New("configuration payload has no domain")
	}
	if len(c.Settings) == 0 {
		c.Settings = json.RawMessage(`{}`)
	}
	return c, nil
}

// Decode strictly decodes settings into v, rejecting unknown fields.
func Decode(settings json.RawMessage, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(settings)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("invalid settings: %w", err)
	}
	return nil
}

// Remover is implemented by plugins that can take their managed
// configuration off the host when a device is retired. Plugins that only
// toggle system state (firewall, packages) leave the host as it is.
type Remover interface {
	Remove(ctx context.Context) Result
}
