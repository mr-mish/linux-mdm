// Package protocol defines the messages exchanged between agent and
// server: the enrollment HTTP API and the WebSocket envelope.
package protocol

import (
	"encoding/base64"

	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/declaration"
	"github.com/mr-mish/linux-mdm/internal/signing"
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
	// PQCAFingerprint is the hex SHA-384 of the server's ML-DSA-87 device
	// CA, if it has one (servers from 0.15.0). An agent that sees it
	// enrolls with an ML-DSA-87 key and checks the CA it gets against it.
	PQCAFingerprint string `json:"pq_ca_sha384,omitempty"`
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
	if e.PQCAFingerprint != "" && len(e.PQCAFingerprint) != 96 {
		return e, errors.New("enrollment string has an invalid ML-DSA-87 CA fingerprint")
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
	// Serial is the hardware serial number (DMI product_serial), if the
	// machine has one. Agents before 0.13.0 send none.
	Serial string `json:"serial,omitempty"`
	// FIPSMode reports whether the agent runs the Go Cryptographic Module
	// in FIPS 140-3 mode, and FIPSModule its version (e.g. v1.26.0).
	// Agents before 0.12.0 send neither.
	FIPSMode   bool   `json:"fips_mode,omitempty"`
	FIPSModule string `json:"fips_module,omitempty"`
	// PQRootKeyID is the ML-DSA-87 root the agent has pinned, if any
	// (agents from 0.14.0).
	PQRootKeyID string `json:"pq_root_key_id,omitempty"`
	// ServerCertAlgorithm is the key algorithm of the server certificate
	// the agent saw on this connection, e.g. "ML-DSA-87" (agents from
	// 0.15.0).
	ServerCertAlgorithm string `json:"server_cert_algorithm,omitempty"`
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
	// RootEndorsement introduces the tenant's ML-DSA-87 root; nil for a
	// tenant without one.
	RootEndorsement *signing.RootEndorsement `json:"root_endorsement,omitempty"`
	// PQCA is the ML-DSA-87 device CA (PEM) that signed Certificate; empty
	// when the ECDSA CA signed it.
	PQCA []byte `json:"pq_ca,omitempty"`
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
	// PQCA says the server has an ML-DSA-87 device CA. An agent whose
	// certificate it did not sign re-keys through /v1/renew with PQ set.
	PQCA bool `json:"pq_ca,omitempty"`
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
	// PolicyRuns are policy runs finished since the last report.
	PolicyRuns []PolicyRun `json:"policy_runs,omitempty"`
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
	Action   string `json:"action"` // lock, reenroll, retire, update_agent, lost_mode, clear_lost_mode
	IssuedAt int64  `json:"issued_at"`

	// Version is the agent version to update to (update_agent).
	Version string `json:"version,omitempty"`
	// LostMessage and LostPhone are shown on screen in Lost mode
	// (lost_mode).
	LostMessage string `json:"lost_message,omitempty"`
	LostPhone   string `json:"lost_phone,omitempty"`

	// Packages are the server's agent packages for Version (update_agent).
	// The agent downloads the one for its package format and architecture
	// and checks it against SHA256 before installing it.
	Packages []AgentPackage `json:"packages,omitempty"`
}

// ActionUpdateAgent asks the agent to install a newer mdm-agent package
// from the server.
const ActionUpdateAgent = "update_agent"

// ActionLostMode keeps every session locked and refuses new logins,
// showing LostMessage and LostPhone, until ActionClearLostMode.
const (
	ActionLostMode      = "lost_mode"
	ActionClearLostMode = "clear_lost_mode"
)

// AgentPackage is one agent package the server offers at /downloads/Name.
type AgentPackage struct {
	Name   string `json:"name"`
	Format string `json:"format"` // deb or rpm
	Arch   string `json:"arch"`   // dpkg architecture (amd64, arm64) or rpm arch (x86_64, aarch64)
	SHA256 string `json:"sha256"`
	// SHA384 is checked too by agents from 0.14.0 (CNSA 2.0 asks for
	// SHA-384); older agents check SHA256 only.
	SHA384 string `json:"sha384,omitempty"`
	Size   int64  `json:"size"`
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
	// PQ asks, without a command, for an ML-DSA-87 certificate for the
	// ML-DSA-87 key in CSR. The server grants it once per device: when it
	// has an ML-DSA-87 CA that did not sign the current certificate.
	PQ bool `json:"pq,omitempty"`
}

// RenewResponse carries the new device certificate (PEM).
type RenewResponse struct {
	Certificate []byte `json:"certificate"`
	// PQCA is the ML-DSA-87 device CA (PEM) that signed Certificate, if
	// it did.
	PQCA []byte `json:"pq_ca,omitempty"`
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

// KindPolicy marks a management declaration that carries a policy: work
// the agent runs on triggers, as often as its frequency allows.
const KindPolicy = "policy"

// Policy triggers.
const (
	TriggerCheckIn    = "check_in"   // the recurring check-in timer
	TriggerStartup    = "startup"    // first run after the device boots
	TriggerLogin      = "login"      // a user logs in
	TriggerNetwork    = "network"    // network addresses changed
	TriggerEnrollment = "enrollment" // the policy first reaches a newly enrolled device
	TriggerCustom     = "custom"     // `mdm-agent policy --event NAME`
)

// Policy execution frequencies.
const (
	FrequencyOncePerComputer        = "once_per_computer"
	FrequencyOncePerUserPerComputer = "once_per_user_per_computer"
	FrequencyOncePerUser            = "once_per_user"
	FrequencyDaily                  = "daily"
	FrequencyWeekly                 = "weekly"
	FrequencyMonthly                = "monthly"
	FrequencyOngoing                = "ongoing"
)

// Script priorities within a policy.
const (
	PriorityBefore = "before"
	PriorityAfter  = "after"
	// PriorityReboot scripts run at the device's next startup.
	PriorityReboot = "reboot"
)

// Retry modes for a failed policy.
const (
	RetryCheckIn = "check_in" // at the next recurring check-in
	RetryTrigger = "trigger"  // the next time one of the policy's triggers fires
)

// PolicyRetry tries a failed policy again. Without it, a failed run counts
// as a run for the policy's frequency, as a successful one does.
type PolicyRetry struct {
	// Attempts is how many more times to try after the first failure (1-10).
	Attempts int    `json:"attempts" yaml:"attempts"`
	On       string `json:"on" yaml:"on"`
}

// PolicyLimits restrict when and where a policy runs. Days and times are
// in the device's time zone.
type PolicyLimits struct {
	// Days the policy may run: mon, tue, wed, thu, fri, sat, sun. Empty
	// means every day.
	Days []string `json:"days,omitempty"`
	// Start and End ("15:04") bound the time of day. End before Start
	// spans midnight. Either may be empty.
	Start string `json:"start,omitempty"`
	End   string `json:"end,omitempty"`
	// WiredOnly runs the policy only on a wired (Ethernet) connection.
	WiredOnly bool `json:"wired_only,omitempty"`
	// Networks (CIDR) the device must have an address in. Empty means any.
	Networks []string `json:"networks,omitempty"`
	// ActiveFrom and ActiveUntil bound the dates the policy runs at all.
	ActiveFrom  time.Time `json:"active_from,omitzero"`
	ActiveUntil time.Time `json:"active_until,omitzero"`
}

// PolicyDeclaration is the payload of a policy declaration. The server
// resolves script references, so the agent gets everything it runs inside
// the signed bundle.
type PolicyDeclaration struct {
	Kind        string   `json:"kind"`
	Name        string   `json:"name"`
	Triggers    []string `json:"triggers"`
	CustomEvent string   `json:"custom_event,omitempty"`
	Frequency   string   `json:"frequency"`
	// CheckInSeconds is the recurring check-in interval.
	CheckInSeconds int `json:"check_in_seconds"`
	// ResetAt (Unix seconds) clears this device's run history for the
	// policy: runs before it don't count towards the frequency.
	ResetAt int64 `json:"reset_at,omitempty"`
	// DoneUsers are the users this policy already ran for on any device
	// (once_per_user).
	DoneUsers []string `json:"done_users,omitempty"`

	Retry  *PolicyRetry  `json:"retry,omitempty"`
	Limits *PolicyLimits `json:"limits,omitempty"`

	Packages    []PolicyPackages `json:"packages,omitempty"`
	Scripts     []PolicyScript   `json:"scripts,omitempty"`
	Files       *PolicyFiles     `json:"files,omitempty"`
	Maintenance *PolicyMaint     `json:"maintenance,omitempty"`
}

// PolicyPackages installs or removes packages with apt or dnf.
type PolicyPackages struct {
	Action string   `json:"action"` // install or remove
	Names  []string `json:"names"`
	// ByFamily adds names per distro family ("debian", "fedora").
	ByFamily map[string][]string `json:"by_family,omitempty"`
}

// PolicyScript is a script from the library with this policy's values.
type PolicyScript struct {
	Name     string `json:"name"`
	Priority string `json:"priority"` // before, after or reboot
	Body     string `json:"body"`
	// Parameters are $4 to $11; empty strings keep their position.
	Parameters     []string `json:"parameters,omitempty"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	// OSIDs limits the script to these os.id values; empty means any.
	OSIDs []string `json:"os_ids,omitempty"`
}

// PolicyFiles is Jamf's "Files and Processes" payload.
type PolicyFiles struct {
	// Command runs as root with /bin/sh -c.
	Command       string   `json:"command,omitempty"`
	DeleteFiles   []string `json:"delete_files,omitempty"`
	KillProcesses []string `json:"kill_processes,omitempty"`
}

// PolicyMaint is the maintenance payload.
type PolicyMaint struct {
	// UpdateInventory reruns extension attributes and sends a full
	// inventory report.
	UpdateInventory bool `json:"update_inventory,omitempty"`
}

// Policy run outcomes.
const (
	RunSucceeded = "succeeded"
	RunFailed    = "failed"
)

// PolicyRun is the agent's record of one policy run.
type PolicyRun struct {
	Policy     string `json:"policy"`
	Version    uint64 `json:"version"`
	Trigger    string `json:"trigger"`
	User       string `json:"user,omitempty"`
	Status     string `json:"status"`
	Output     string `json:"output"`
	StartedAt  int64  `json:"started_at"`
	FinishedAt int64  `json:"finished_at"`
}
