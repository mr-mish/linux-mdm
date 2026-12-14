package pki

import (
	"crypto/ecdsa"
	"crypto/fips140"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"slices"
)

// Post-quantum TLS settings.
//
// Every connection uses TLS 1.3. Go picks the key exchange in its own fixed
// order (X25519MLKEM768 first) among the groups both sides allow, so the
// server and the agent restrict the list rather than reorder it:
//
//   - Go clients (agent, mdmctl, mdm-control) offer only the ML-KEM-1024
//     groups, so every device connection gets SecP384r1MLKEM1024, the hybrid
//     of CNSA 1.0's P-384 and CNSA 2.0's ML-KEM-1024.
//   - The server also accepts X25519MLKEM768 and SecP256r1MLKEM768 for
//     browsers using the console, and classical groups for browsers that have
//     no post-quantum key exchange yet. A crypto profile that refuses those
//     for devices is a separate, later setting.
var (
	// ClientCurves are the key exchanges agents offer. Servers are always
	// upgraded before their agents, so agents need no older fallback.
	ClientCurves = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024}
	// AdminCurves are offered by mdmctl and mdm-control, which may talk to
	// a server one release behind. They add X25519MLKEM768, which Go
	// servers before 1.26 support and Go always prefers when both sides
	// offer it, so admin connections stay post-quantum but use ML-KEM-768.
	AdminCurves = []tls.CurveID{tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.X25519MLKEM768}
	// ServerCurves are the key exchanges the server accepts.
	ServerCurves = []tls.CurveID{
		tls.SecP384r1MLKEM1024, tls.MLKEM1024,
		tls.X25519MLKEM768, tls.SecP256r1MLKEM768,
		tls.CurveP384, tls.CurveP256, tls.X25519,
	}
)

// PostQuantum reports whether a TLS key exchange resists a quantum attacker.
func PostQuantum(id tls.CurveID) bool {
	switch id {
	case tls.SecP384r1MLKEM1024, tls.MLKEM1024, tls.X25519MLKEM768, tls.SecP256r1MLKEM768:
		return true
	}
	return false
}

// ALPNPostQuantum is the ALPN protocol an agent offers once it trusts the
// ML-DSA-87 device CA. The server answers it with its ML-DSA-87
// certificate chain; every other client (browsers, curl, older agents,
// mdmctl) gets the ECDSA chain. The server never selects the protocol, so
// a server that does not know it simply ignores it.
const ALPNPostQuantum = "lmdm-pq/1"

// ClientTLS returns the agent's TLS 1.3 client configuration: it trusts
// roots and offers only ML-KEM-1024 key exchanges.
func ClientTLS(roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		RootCAs:          roots,
		CurvePreferences: slices.Clone(ClientCurves),
	}
}

// AdminTLS returns the TLS 1.3 client configuration for mdmctl and
// mdm-control: post-quantum key exchange only, see AdminCurves.
func AdminTLS(roots *x509.CertPool) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		RootCAs:          roots,
		CurvePreferences: slices.Clone(AdminCurves),
	}
}

// FIPS describes the FIPS 140-3 state of this binary.
type FIPS struct {
	// Enabled reports whether the Go Cryptographic Module runs in FIPS 140-3
	// mode (built with GOFIPS140 or run with GODEBUG=fips140=on).
	Enabled bool `json:"enabled"`
	// Module is the module version, e.g. "v1.26.0" (CMVP certificate
	// #5581), or "latest" for a build that is not pinned to a validated
	// snapshot.
	Module string `json:"module"`
}

// FIPSState reports the FIPS 140-3 state of the running binary.
func FIPSState() FIPS {
	return FIPS{Enabled: fips140.Enabled(), Module: fips140.Version()}
}

// Validated reports whether the binary runs a CMVP-validated module
// version in FIPS mode.
func (f FIPS) Validated() bool {
	return f.Enabled && (f.Module == "v1.0.0" || f.Module == "v1.26.0")
}

// String is a one-line summary for logs and --version output.
func (f FIPS) String() string {
	switch {
	case !f.Enabled:
		return "FIPS 140-3 mode off (module " + f.Module + ")"
	case f.Validated():
		return "FIPS 140-3 mode on, Go Cryptographic Module " + f.Module + " (validated)"
	default:
		return "FIPS 140-3 mode on, Go Cryptographic Module " + f.Module + " (not a validated version)"
	}
}

// KeyAlgorithm names a certificate's public key algorithm, with the curve
// or parameter set: "ECDSA P-256", "Ed25519", "ML-DSA-87".
func KeyAlgorithm(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	case *mldsa.PublicKey:
		return k.Parameters().String()
	}
	return c.PublicKeyAlgorithm.String()
}
