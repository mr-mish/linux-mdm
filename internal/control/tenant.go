// Package control is the tenant control plane (mdm-control): it gives each
// customer a dedicated Linux MDM stack (silo model). For each tenant it
// reserves an address, creates a server with a cloud provider, installs the
// MDM server there with freshly generated keys and tokens, checks it is
// healthy, and then upgrades, suspends, rotates keys for or deletes it.
//
// The control plane keeps its own state (a JSON file) and never touches a
// tenant's MDM database: each tenant server is the single-tenant server
// from deploy/docker-compose.yml, with the tenant ID baked into its keys.
package control

import (
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/mr-mish/linux-mdm/internal/signing"
)

// Tenant states.
const (
	StatusProvisioning = "provisioning"
	StatusReady        = "ready"
	StatusUpgrading    = "upgrading"
	StatusSuspended    = "suspended"
	StatusDeleting     = "deleting"
	StatusDeleted      = "deleted"
	StatusFailed       = "failed"
)

// Busy reports whether a state means an operation is running.
func Busy(status string) bool {
	return status == StatusProvisioning || status == StatusUpgrading || status == StatusDeleting
}

// Tenant is one customer and the infrastructure that serves it.
type Tenant struct {
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Provider string `json:"provider"`
	Region   string `json:"region"`
	Size     string `json:"size"`
	// Ref is the git ref (tag, branch or commit) the server runs.
	Ref     string `json:"ref"`
	Version string `json:"version,omitempty"`

	Status string `json:"status"`
	// Step is what the running operation is doing, or what failed.
	Step  string `json:"step,omitempty"`
	Error string `json:"error,omitempty"`

	// PublicHost is the reserved address devices use (MDM_PUBLIC_HOST).
	// It is reserved before the server exists and never changes.
	PublicHost string `json:"public_host,omitempty"`
	// Resources are provider IDs: server, ip, firewall.
	Resources map[string]string `json:"resources,omitempty"`
	// SnapshotID is the final snapshot taken before deletion.
	SnapshotID string `json:"snapshot_id,omitempty"`

	// HostKey is the server's SSH host public key (authorized_keys form),
	// generated here and installed at boot, so SSH is verified from the
	// first connection.
	HostKey string `json:"host_key,omitempty"`
	// CAPEM is the tenant server's device CA, read over verified SSH.
	CAPEM         string `json:"ca_pem,omitempty"`
	CAFingerprint string `json:"ca_fingerprint,omitempty"`

	SigningKeyExpires time.Time `json:"signing_key_expires,omitempty"`

	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`

	// Sealed holds the tenant's secrets (Secrets), encrypted.
	Sealed []byte `json:"sealed,omitempty"`
}

// URL is the tenant server's base URL.
func (t *Tenant) URL() string {
	if t.PublicHost == "" {
		return ""
	}
	return "https://" + t.PublicHost + ":8443"
}

// Secrets are a tenant's secrets. They are stored encrypted.
type Secrets struct {
	AdminToken string `json:"admin_token"`
	DBPassword string `json:"db_password"`
	// RootKey is the tenant's root signing key (ed25519 seed). It never
	// leaves the control plane.
	RootKey []byte `json:"root_key"`
	// PQRootKey is the tenant's ML-DSA-87 root signing key (seed). Tenants
	// made before it existed get one at their next key rotation.
	PQRootKey []byte `json:"pq_root_key,omitempty"`
	// HostKey is the server's SSH host key (ed25519 seed).
	HostKey []byte `json:"host_key"`
	// Enrollment is the latest enrollment string minted for the tenant.
	Enrollment string `json:"enrollment,omitempty"`
}

var slugRE = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}[a-z0-9]$`)

// ValidSlug checks a tenant slug: 3-32 characters, lowercase letters,
// digits and dashes, starting with a letter. It names the server, its
// firewall and the tenant ID in its keys.
func ValidSlug(s string) error {
	if !slugRE.MatchString(s) {
		return fmt.Errorf("tenant slug %q: use 3-32 lowercase letters, digits and dashes, starting with a letter", s)
	}
	if s == "default" {
		return errors.New(`tenant slug "default" is reserved for the single-server setup`)
	}
	return nil
}

// ErrNotFound is returned for an unknown tenant.
var ErrNotFound = errors.New("tenant not found")

// Store keeps tenants in a JSON file, written atomically.
type Store struct {
	path    string
	mu      sync.Mutex
	tenants map[string]*Tenant
}

// OpenStore opens (or creates) the state file at path.
func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, tenants: map[string]*Tenant{}}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, os.MkdirAll(filepath.Dir(path), 0o700)
	}
	if err != nil {
		return nil, err
	}
	var list []*Tenant
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, t := range list {
		s.tenants[t.Slug] = t
	}
	return s, nil
}

func (s *Store) saveLocked() error {
	list := make([]*Tenant, 0, len(s.tenants))
	for _, t := range s.tenants {
		list = append(list, t)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Slug < list[j].Slug })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Insert adds a new tenant. It fails if the slug is taken, including by a
// deleted tenant (its snapshot is still named after it).
func (s *Store) Insert(t *Tenant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.tenants[t.Slug]; ok {
		return fmt.Errorf("tenant %q already exists", t.Slug)
	}
	c := *t
	s.tenants[t.Slug] = &c
	return s.saveLocked()
}

// Get returns a copy of a tenant.
func (s *Store) Get(slug string) (*Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tenants[slug]
	if !ok {
		return nil, ErrNotFound
	}
	c := *t
	c.Resources = cloneMap(t.Resources)
	return &c, nil
}

// List returns copies of all tenants, by slug.
func (s *Store) List() []*Tenant {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Tenant, 0, len(s.tenants))
	for _, t := range s.tenants {
		c := *t
		c.Resources = cloneMap(t.Resources)
		out = append(out, &c)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slug < out[j].Slug })
	return out
}

// Update applies fn to a tenant and saves it.
func (s *Store) Update(slug string, fn func(t *Tenant) error) (*Tenant, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tenants[slug]
	if !ok {
		return nil, ErrNotFound
	}
	c := *t
	c.Resources = cloneMap(t.Resources)
	if err := fn(&c); err != nil {
		return nil, err
	}
	c.UpdatedAt = time.Now().UTC()
	s.tenants[slug] = &c
	if err := s.saveLocked(); err != nil {
		return nil, err
	}
	r := c
	r.Resources = cloneMap(c.Resources)
	return &r, nil
}

func cloneMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	c := make(map[string]string, len(m))
	for k, v := range m {
		c[k] = v
	}
	return c
}

// pqRoot returns the ML-DSA-87 root key, or nil for a tenant without one.
func (s *Secrets) pqRoot() (*mldsa.PrivateKey, error) {
	if len(s.PQRootKey) == 0 {
		return nil, nil
	}
	return signing.PQKeyFromSeed(s.PQRootKey)
}
