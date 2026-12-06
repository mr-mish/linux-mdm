package control

import (
	"context"
	"errors"
)

// ServerSpec is a server to create for a tenant.
type ServerSpec struct {
	// Name is the server's name at the provider (mdm-<slug>).
	Name   string
	Region string
	Size   string
	// UserData is the first-boot script (cloud-init) that installs the
	// MDM stack. See BootScript.
	UserData string
	// Boot is the same configuration, structured, for providers that
	// don't run scripts (the test provider).
	Boot *BootConfig
	// Tags label the server at the provider.
	Tags []string
	// AdminSources are the addresses allowed to reach SSH (CIDRs). Empty
	// means SSH is open to everyone (keys only, password login is off).
	AdminSources []string
}

// Provider is a cloud provider that hosts tenant servers.
type Provider interface {
	// Name is the provider's short name (digitalocean).
	Name() string
	// Check verifies the credentials and that region and size exist,
	// before anything is created.
	Check(ctx context.Context, region, size string) error
	// ReserveIP reserves a static public address in region.
	ReserveIP(ctx context.Context, region string) (ip string, err error)
	// CreateServer creates and boots the server, with a firewall that
	// allows 8443 from anywhere and SSH from spec.AdminSources, attaches
	// the reserved ip, and returns its resource IDs ("server",
	// "firewall"). It returns once the server is running; the boot script
	// may still be working.
	CreateServer(ctx context.Context, spec ServerSpec, ip string) (map[string]string, error)
	PowerOff(ctx context.Context, res map[string]string) error
	PowerOn(ctx context.Context, res map[string]string) error
	// Snapshot takes a snapshot of a powered-off server.
	Snapshot(ctx context.Context, res map[string]string, name string) (id string, err error)
	// Destroy deletes the server and its firewall. Missing resources are
	// not an error, so a half-created tenant can be cleaned up.
	Destroy(ctx context.Context, res map[string]string) error
	// ReleaseIP gives the reserved address back.
	ReleaseIP(ctx context.Context, ip string) error
}

// Host runs operations on a tenant server. Over SSH (SSHHost), each is a
// shell command; the test provider implements them directly.
type Host interface {
	// Provisioned reports whether the boot script finished and the MDM
	// server answers /healthz locally. A boot script that failed returns
	// an error with the end of its log.
	Provisioned(ctx context.Context) (bool, error)
	// CACert returns the MDM server's device CA certificate (PEM).
	CACert(ctx context.Context) ([]byte, error)
	// Upgrade runs scripts/upgrade-server.sh ref, which backs up, upgrades
	// and rolls back on failure. It returns the script's output.
	Upgrade(ctx context.Context, ref string) (string, error)
	// InstallServerKeys replaces deploy/keys/server and restarts the
	// server. files maps file names to contents.
	InstallServerKeys(ctx context.Context, files map[string][]byte) error
	Close() error
}

// Connector opens a Host for a tenant.
type Connector interface {
	Connect(ctx context.Context, t *Tenant, sec *Secrets) (Host, error)
}

// errNotReady is returned while a server can't be reached yet.
var errNotReady = errors.New("not reachable yet")
