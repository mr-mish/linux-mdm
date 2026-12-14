package agent

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/signing"
)

// DefaultStateDir is where a root agent keeps its identity.
const DefaultStateDir = "/var/lib/linux-mdm"

// Files in the state directory.
const (
	fileKey  = "device.key"
	fileCert = "device.crt"
	fileCA   = "ca.crt"
	// filePQCA is the ML-DSA-87 device CA, present once the device
	// certificate comes from it (agents from 0.15.0).
	filePQCA  = "pq-ca.crt"
	fileState = "enrollment.json"
)

// Enrollment is the persisted result of enrolling.
type Enrollment struct {
	DeviceID   string            `json:"device_id"`
	TenantID   string            `json:"tenant_id"`
	ServerURL  string            `json:"server_url"`
	GatewayURL string            `json:"gateway_url"`
	RootPublic ed25519.PublicKey `json:"root_public_key"`
	// PQRoot is the pinned ML-DSA-87 root public key, from enrollment or
	// from the ed25519 root's endorsement in a later bundle. Once set,
	// every bundle and command must carry a valid ML-DSA-87 signature.
	PQRoot []byte `json:"pq_root_public_key,omitempty"`
}

// PQRootKeyID returns the pinned ML-DSA-87 root's key ID, or "".
func (e *Enrollment) PQRootKeyID() string {
	pub, err := signing.ParsePQPublicKey(e.PQRoot)
	if len(e.PQRoot) == 0 || err != nil {
		return ""
	}
	return signing.PQKeyID(pub)
}

// Identity is everything the agent needs to connect.
type Identity struct {
	Enrollment
	TLSCert tls.Certificate
	CA      *x509.Certificate
	// PQCA is the ML-DSA-87 device CA, or nil before the device moved to
	// it. The agent then also trusts the server's ML-DSA-87 chain.
	PQCA *x509.Certificate
}

// ErrNotEnrolled is returned when the state directory has no identity.
var ErrNotEnrolled = errors.New("device is not enrolled; run `mdm-agent enroll <enrollment-string>` first")

// LoadIdentity reads the identity from dir.
func LoadIdentity(dir string) (*Identity, error) {
	var e Enrollment
	if err := signing.ReadJSON(filepath.Join(dir, fileState), &e); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrNotEnrolled
		}
		return nil, err
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, fileCert), filepath.Join(dir, fileKey))
	if err != nil {
		return nil, fmt.Errorf("load device certificate: %w", err)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, fileCA))
	if err != nil {
		return nil, err
	}
	ca, err := pki.ParseCertPEM(caPEM)
	if err != nil {
		return nil, err
	}
	id := &Identity{Enrollment: e, TLSCert: cert, CA: ca}
	if b, err := os.ReadFile(filepath.Join(dir, filePQCA)); err == nil {
		if id.PQCA, err = pki.ParseCertPEM(b); err != nil {
			return nil, fmt.Errorf("%s: %w", filePQCA, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return id, nil
}

// IsEnrolled reports whether dir holds an enrollment.
// RevokedFile marks a state directory whose device the server revoked.
const RevokedFile = "revoked"

// MarkRevoked records that the server revoked this device, so a later
// enrollment replaces the state instead of refusing.
func MarkRevoked(dir string) error {
	return os.WriteFile(filepath.Join(dir, RevokedFile), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o600)
}

// IsRevoked says whether the server revoked the enrolled device.
func IsRevoked(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, RevokedFile))
	return err == nil
}

func IsEnrolled(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, fileState))
	return err == nil
}

// Verifier returns the bundle and command verifier for this identity. It
// holds the pinned ML-DSA-87 root, if any; when a bundle introduces one,
// it is pinned in stateDir's enrollment.json (if stateDir is set).
func (id *Identity) Verifier(stateDir string) (*signing.Verifier, error) {
	v := &signing.Verifier{RootPub: id.RootPublic, TenantID: id.TenantID}
	if len(id.PQRoot) > 0 {
		pub, err := signing.ParsePQPublicKey(id.PQRoot)
		if err != nil {
			return nil, fmt.Errorf("pinned ML-DSA-87 root: %w", err)
		}
		v.PQRoot = pub
	}
	if stateDir != "" {
		v.PinPQRoot = func(end *signing.RootEndorsement) error {
			var e Enrollment
			if err := signing.ReadJSON(filepath.Join(stateDir, fileState), &e); err != nil {
				return err
			}
			e.PQRoot = end.PQPublicKey
			return writeJSONAtomic(filepath.Join(stateDir, fileState), &e, 0o600)
		}
	}
	return v, nil
}

// writeJSONAtomic replaces path with v as JSON, so a crash leaves either
// the old or the new file.
func writeJSONAtomic(path string, v any, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := signing.WriteJSON(tmp, v, perm); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
