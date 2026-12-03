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
	"time"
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
	// SelfService lists the profiles the device's users may install or
	// remove in Self Service.
	SelfService []SelfServiceProfile `json:"self_service,omitempty"`
}

// SelfServiceProfile is a profile offered in Self Service.
type SelfServiceProfile struct {
	Profile string `json:"profile"`
	SelfService
	Installed bool `json:"installed,omitempty"`
}

// SelfServiceRequest is a user's choice in Self Service: install or
// remove a profile.
type SelfServiceRequest struct {
	Profile string `json:"profile"`
	Install bool   `json:"install"`
	User    string `json:"user,omitempty"`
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
	// SelfService are profile installs and removals users asked for.
	SelfService []SelfServiceRequest `json:"self_service,omitempty"`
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
	Action   string `json:"action"` // lock, reenroll, retire, update_agent
	IssuedAt int64  `json:"issued_at"`

	// Version is the agent version to update to (update_agent).
	Version string `json:"version,omitempty"`
	// Packages are the server's agent packages for Version (update_agent).
	// The agent downloads the one for its package format and architecture
	// and checks it against SHA256 before installing it.
	Packages []AgentPackage `json:"packages,omitempty"`
}

// ActionUpdateAgent asks the agent to install a newer mdm-agent package
// from the server.
const ActionUpdateAgent = "update_agent"

// AgentPackage is one agent package the server offers at /downloads/Name.
type AgentPackage struct {
	Name   string `json:"name"`
	Format string `json:"format"` // deb or rpm
	Arch   string `json:"arch"`   // dpkg architecture (amd64, arm64) or rpm arch (x86_64, aarch64)
	SHA256 string `json:"sha256"`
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
	// TriggerSelfService is a user running the policy in Self Service. It
	// is not chosen as a trigger: offering a policy in Self Service is.
	TriggerSelfService = "self_service"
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

// SelfService offers a policy or profile to the device's users in Self
// Service.
type SelfService struct {
	// Name is shown instead of the policy or profile name.
	Name        string `json:"name,omitempty" yaml:"name"`
	Description string `json:"description,omitempty" yaml:"description"`
	Category    string `json:"category,omitempty" yaml:"category"`
	// Button is the label of the run or install button.
	Button string `json:"button,omitempty" yaml:"button"`
}

// PolicyUserInteraction tells the logged-in user about a policy run and
// lets them put it off for a while.
type PolicyUserInteraction struct {
	// Message is shown before the policy runs. With DeferHours, the user
	// can choose to run it later.
	Message string `json:"message,omitempty" yaml:"message"`
	// DeferHours is how long the user may keep putting the policy off
	// (1-720); after that it runs without asking. 0 means no deferral.
	DeferHours int `json:"defer_hours,omitempty" yaml:"defer_hours"`
	// FinishMessage is shown after a successful run.
	FinishMessage string `json:"finish_message,omitempty" yaml:"finish_message"`
}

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

	Retry       *PolicyRetry  `json:"retry,omitempty"`
	Limits      *PolicyLimits `json:"limits,omitempty"`
	SelfService *SelfService  `json:"self_service,omitempty"`
	// UserInteraction prompts the logged-in user.
	UserInteraction *PolicyUserInteraction `json:"user_interaction,omitempty"`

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
