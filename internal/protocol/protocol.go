// Package protocol defines the messages exchanged between agent and
// server: the enrollment HTTP API and the WebSocket envelope.
package protocol

import (
	"encoding/base64"

	"encoding/json"
	"errors"
	"fmt"
	"github.com/mr-mish/linux-mdm/internal/declaration"
	"strings"
)

// Version is the wire protocol version. The agent sends it in Hello and
// the server rejects versions it does not support.
const Version = 1

// EnrollmentPrefix starts every enrollment string.
const EnrollmentPrefix = "mdm1:"

// EnrollmentInfo is what an admin hands to a device to enroll it. It
// carries the server URL, a single-use token and the fingerprint of the
// server's CA, so the agent can trust the server on first contact.
type EnrollmentInfo struct {
	ServerURL     string `json:"url"`
	Token         string `json:"token"`
	CAFingerprint string `json:"ca_sha256"`
}

// Encode returns the enrollment string, e.g. "mdm1:eyJ1cmwiOi...".
func (e EnrollmentInfo) Encode() string {
	b, _ := json.Marshal(e)
	return EnrollmentPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// ParseEnrollment decodes an enrollment string.
func ParseEnrollment(s string) (EnrollmentInfo, error) {
	var e EnrollmentInfo
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, EnrollmentPrefix) {
		return e, fmt.Errorf("enrollment string must start with %q", EnrollmentPrefix)
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(s, EnrollmentPrefix))
	if err != nil {
		return e, fmt.Errorf("decode enrollment string: %w", err)
	}
	if err := json.Unmarshal(b, &e); err != nil {
		return e, fmt.Errorf("decode enrollment string: %w", err)
	}
	if e.ServerURL == "" || e.Token == "" || len(e.CAFingerprint) != 64 {
		return e, errors.New("enrollment string is incomplete")
	}
	return e, nil
}

// DeviceInfo describes a device. It is sent at enrollment and in Hello.
type DeviceInfo struct {
	Hostname     string `json:"hostname"`
	OSID         string `json:"os_id"`          // e.g. ubuntu, fedora, debian, raspbian
	OSVersion    string `json:"os_version"`     // e.g. 24.04
	OSPretty     string `json:"os_pretty_name"` // e.g. Ubuntu 24.04.1 LTS
	Kernel       string `json:"kernel"`
	Arch         string `json:"arch"` // GOARCH, e.g. amd64, arm64
	AgentVersion string `json:"agent_version"`
	MachineID    string `json:"machine_id,omitempty"`
}

// EnrollRequest is POSTed to /v1/enroll.
type EnrollRequest struct {
	Token  string     `json:"token"`
	CSR    []byte     `json:"csr"` // DER-encoded PKCS#10
	Device DeviceInfo `json:"device"`
}

// EnrollResponse is returned by /v1/enroll.
type EnrollResponse struct {
	DeviceID    string `json:"device_id"`
	TenantID    string `json:"tenant_id"`
	Certificate []byte `json:"certificate"` // PEM device certificate
	CA          []byte `json:"ca"`          // PEM CA certificate
	RootPublic  []byte `json:"root_public_key"`
	GatewayURL  string `json:"gateway_url"`
}

// Message types on the WebSocket.
const (
	TypeHello   = "hello"   // agent -> server, first message
	TypeWelcome = "welcome" // server -> agent
	TypeError   = "error"   // either direction
	TypeBundle  = "bundle"  // server -> agent: signing.Envelope wrapping a Bundle
	TypeStatus  = "status"  // agent -> server: StatusReport
)

// Envelope wraps every WebSocket message.
type Envelope struct {
	Type    string          `json:"type"`
	ID      string          `json:"id,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
}

// NewEnvelope marshals payload into an envelope.
func NewEnvelope(typ string, payload any) (*Envelope, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	return &Envelope{Type: typ, Payload: raw}, nil
}

// Hello is the agent's first message after connecting.
type Hello struct {
	ProtocolVersion int        `json:"protocol_version"`
	Device          DeviceInfo `json:"device"`
	// Capabilities lists the payload plugin domains this agent supports.
	Capabilities []string `json:"capabilities"`
}

// Welcome acknowledges Hello.
type Welcome struct {
	DeviceID          string `json:"device_id"`
	HeartbeatSeconds  int    `json:"heartbeat_seconds"`
	ServerTimeUnixSec int64  `json:"server_time"`
}

// Error reports a protocol-level error.
type Error struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// BundleItem is a declaration plus the enforcement level of the profile it
// came from.
type BundleItem struct {
	declaration.Declaration
	Enforcement string `json:"enforcement"`
}

// Bundle is everything that applies to one device. It travels inside a
// signed envelope; the manifest lists the same declarations as Items.
type Bundle struct {
	Manifest declaration.Manifest `json:"manifest"`
	Items    []BundleItem         `json:"items"`
}

// Declaration states reported by the agent.
const (
	StateApplied     = "applied"
	StateDrifted     = "drifted"
	StateFailed      = "failed"
	StateUnsupported = "unsupported"
)

// DeclarationStatus is the agent's report on one declaration.
type DeclarationStatus struct {
	Identifier string `json:"identifier"`
	Version    uint64 `json:"version"`
	State      string `json:"state"`
	Reason     string `json:"reason,omitempty"`
}

// StatusReport is sent after each reconcile and when status items change.
// Full is set on the daily snapshot and after reconnecting.
type StatusReport struct {
	Full         bool                       `json:"full"`
	Declarations []DeclarationStatus        `json:"declarations,omitempty"`
	Items        map[string]json.RawMessage `json:"items,omitempty"`
}

// Remote action messages.
const (
	TypeCommand       = "command"        // server -> agent: signing.Envelope wrapping a Command
	TypeCommandResult = "command_result" // agent -> server: CommandResult
)

// Command is a signed remote action for one device.
type Command struct {
	ID       string `json:"id"`
	TenantID string `json:"tenant_id"`
	DeviceID string `json:"device_id"`
	Action   string `json:"action"` // lock, reenroll, retire
	IssuedAt int64  `json:"issued_at"`
}

// CommandResult reports how a command went.
type CommandResult struct {
	ID     string `json:"id"`
	State  string `json:"state"` // succeeded or failed
	Detail string `json:"detail,omitempty"`
}

// RenewRequest is POSTed to /v1/renew over mTLS to re-enroll: the device
// gets a new certificate for a new key, and the old one stops working.
type RenewRequest struct {
	CommandID string `json:"command_id"`
	CSR       []byte `json:"csr"`
}

// RenewResponse carries the new device certificate (PEM).
type RenewResponse struct {
	Certificate []byte `json:"certificate"`
}

// KindExtensionAttributes marks the management declaration that carries
// extension attribute scripts. The agent runs each script now and then
// and reports its result as the status item "ea.<name>".
const KindExtensionAttributes = "extension-attributes"

// AttributeScripts is the payload of that declaration.
type AttributeScripts struct {
	Kind string `json:"kind"`
	// IntervalSeconds is how often each script runs; a changed script
	// runs at once.
	IntervalSeconds int               `json:"interval_seconds"`
	Attributes      []AttributeScript `json:"attributes"`
}

// AttributeScript is one extension attribute the agent computes.
type AttributeScript struct {
	Name           string `json:"name"`
	DataType       string `json:"data_type"`
	Script         string `json:"script"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}
