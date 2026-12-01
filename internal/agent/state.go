package agent

import (
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/signing"
)

// DefaultStateDir is where a root agent keeps its identity.
const DefaultStateDir = "/var/lib/linux-mdm"

// Files in the state directory.
const (
	fileKey   = "device.key"
	fileCert  = "device.crt"
	fileCA    = "ca.crt"
	fileState = "enrollment.json"
)

// Enrollment is the persisted result of enrolling.
type Enrollment struct {
	DeviceID   string            `json:"device_id"`
	TenantID   string            `json:"tenant_id"`
	ServerURL  string            `json:"server_url"`
	GatewayURL string            `json:"gateway_url"`
	RootPublic ed25519.PublicKey `json:"root_public_key"`
}

// Identity is everything the agent needs to connect.
type Identity struct {
	Enrollment
	TLSCert tls.Certificate
	CA      *x509.Certificate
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
	return &Identity{Enrollment: e, TLSCert: cert, CA: ca}, nil
}

// IsEnrolled reports whether dir holds an enrollment.
func IsEnrolled(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, fileState))
	return err == nil
}
