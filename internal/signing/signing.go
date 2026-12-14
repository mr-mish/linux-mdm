// Package signing implements the per-tenant two-level key hierarchy used
// to sign declaration bundles.
//
// An offline root key (ed25519) certifies an online signing key. Devices
// pin the root public key at enrollment and accept a bundle only if it is
// signed by a signing key that the root has certified and that is within
// its validity window. Signing keys can be rotated by issuing a new
// certificate; devices never need to re-enroll.
//
// The hierarchy is hybrid post-quantum (see pq.go): next to each ed25519
// key there can be an ML-DSA-87 key (FIPS 204). The ML-DSA-87 root also
// certifies the signing certificate, and every envelope carries an
// ML-DSA-87 signature as well as the ed25519 one. Agents that have pinned
// the ML-DSA-87 root require both chains to verify; older agents ignore
// the new fields and keep checking ed25519 only.
package signing

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// KeyID returns a short stable identifier for a public key.
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// Cert is a root-signed statement that a signing key may sign bundles for
// a tenant during a time window.
type Cert struct {
	TenantID  string            `json:"tenant_id"`
	KeyID     string            `json:"key_id"`
	PublicKey ed25519.PublicKey `json:"public_key"`
	NotBefore time.Time         `json:"not_before"`
	NotAfter  time.Time         `json:"not_after"`
	RootKeyID string            `json:"root_key_id"`
	Signature []byte            `json:"signature,omitempty"`
	// PQ is the ML-DSA-87 half of the certificate; nil for a classical
	// tenant. It is not covered by the ed25519 signature, so agents that
	// predate it verify the same bytes as before.
	PQ *PQCert `json:"pq,omitempty"`
}

func (c *Cert) signedBytes() ([]byte, error) {
	cp := *c
	cp.Signature = nil
	cp.PQ = nil
	b, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	return append([]byte("linux-mdm signing-cert v1\x00"), b...), nil
}

// IssueCert certifies signingPub with the root key.
func IssueCert(root ed25519.PrivateKey, tenantID string, signingPub ed25519.PublicKey, notBefore, notAfter time.Time) (*Cert, error) {
	c := &Cert{
		TenantID:  tenantID,
		KeyID:     KeyID(signingPub),
		PublicKey: signingPub,
		NotBefore: notBefore.UTC().Truncate(time.Second),
		NotAfter:  notAfter.UTC().Truncate(time.Second),
		RootKeyID: KeyID(root.Public().(ed25519.PublicKey)),
	}
	msg, err := c.signedBytes()
	if err != nil {
		return nil, err
	}
	c.Signature = ed25519.Sign(root, msg)
	return c, nil
}

// Verify checks the certificate against a pinned root key and a time.
func (c *Cert) Verify(rootPub ed25519.PublicKey, tenantID string, now time.Time) error {
	if c.RootKeyID != KeyID(rootPub) {
		return errors.New("signing cert issued by a different root key")
	}
	msg, err := c.signedBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(rootPub, msg, c.Signature) {
		return errors.New("signing cert signature invalid")
	}
	if c.TenantID != tenantID {
		return fmt.Errorf("signing cert is for tenant %q, not %q", c.TenantID, tenantID)
	}
	if c.KeyID != KeyID(c.PublicKey) {
		return errors.New("signing cert key id mismatch")
	}
	if now.Before(c.NotBefore) || now.After(c.NotAfter) {
		return fmt.Errorf("signing cert not valid at %s (valid %s to %s)", now.UTC().Format(time.RFC3339), c.NotBefore.Format(time.RFC3339), c.NotAfter.Format(time.RFC3339))
	}
	return nil
}

// Envelope is a signed payload together with the certificate of the key
// that signed it.
type Envelope struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
	Cert      *Cert  `json:"cert"`
	// PQSignature is the ML-DSA-87 signature of the payload by the
	// signing key in Cert.PQ.
	PQSignature []byte `json:"pq_signature,omitempty"`
	// Endorsement introduces the tenant's ML-DSA-87 root to agents that
	// have pinned only the ed25519 root.
	Endorsement *RootEndorsement `json:"root_endorsement,omitempty"`
}

func envelopeMessage(payload []byte) []byte {
	return append([]byte("linux-mdm bundle v1\x00"), payload...)
}

// Signer signs payloads with an online signing key.
type Signer struct {
	Key  ed25519.PrivateKey
	Cert *Cert
	// PQKey is the ML-DSA-87 signing key certified in Cert.PQ, and
	// Endorsement the root endorsement sent along; both nil for a
	// classical tenant.
	PQKey       *mldsa.PrivateKey
	Endorsement *RootEndorsement
}

// Sign wraps payload in a signed envelope.
func (s *Signer) Sign(payload []byte) *Envelope {
	e := &Envelope{
		Payload:   payload,
		Signature: ed25519.Sign(s.Key, envelopeMessage(payload)),
		Cert:      s.Cert,
	}
	if s.PQKey != nil {
		sig, err := s.PQKey.Sign(nil, payload, &mldsa.Options{Context: ctxBundle})
		if err != nil {
			// Only fails for a bad context string, which is a constant.
			panic("signing: ML-DSA-87 sign: " + err.Error())
		}
		e.PQSignature = sig
		e.Endorsement = s.Endorsement
	}
	return e
}

// Verifier checks envelopes on the device.
type Verifier struct {
	RootPub  ed25519.PublicKey
	TenantID string
	// PQRoot is the pinned ML-DSA-87 root. Once set, every envelope must
	// also carry a valid ML-DSA-87 chain: there is no way back to
	// ed25519 only. Read and set it with PQRootKey and pin.
	PQRoot *mldsa.PublicKey
	// PinPQRoot persists an ML-DSA-87 root that an envelope introduced
	// with an endorsement from RootPub. Without it the endorsement is
	// ignored and the verifier stays classical.
	PinPQRoot func(*RootEndorsement) error
	// RevokedKeyIDs lists signing keys that must no longer be trusted.
	RevokedKeyIDs map[string]bool
	Now           func() time.Time

	mu sync.Mutex // guards PQRoot
}

// Open verifies an envelope and returns its payload.
func (v *Verifier) Open(e *Envelope) ([]byte, error) {
	payload, err := v.openClassical(e)
	if err != nil {
		return nil, err
	}
	pq, err := v.pqRoot(e)
	if err != nil {
		return nil, err
	}
	if pq == nil {
		return payload, nil
	}
	pub, err := e.Cert.VerifyPQ(pq, v.TenantID)
	if err != nil {
		return nil, err
	}
	if err := mldsa.Verify(pub, e.Payload, e.PQSignature, &mldsa.Options{Context: ctxBundle}); err != nil {
		return nil, errors.New("bundle ML-DSA-87 signature invalid")
	}
	return payload, nil
}

// openClassical checks the ed25519 chain.
func (v *Verifier) openClassical(e *Envelope) ([]byte, error) {
	if e == nil || e.Cert == nil {
		return nil, errors.New("unsigned bundle")
	}
	now := time.Now()
	if v.Now != nil {
		now = v.Now()
	}
	if err := e.Cert.Verify(v.RootPub, v.TenantID, now); err != nil {
		return nil, err
	}
	if v.RevokedKeyIDs[e.Cert.KeyID] {
		return nil, fmt.Errorf("signing key %s is revoked", e.Cert.KeyID)
	}
	if !ed25519.Verify(e.Cert.PublicKey, envelopeMessage(e.Payload), e.Signature) {
		return nil, errors.New("bundle signature invalid")
	}
	return e.Payload, nil
}

// --- key files ---

type keyFile struct {
	Kind string `json:"kind"`
	// Algorithm is "ML-DSA-87" for post-quantum keys; empty means ed25519.
	Algorithm  string `json:"algorithm,omitempty"`
	PrivateKey string `json:"private_key"`
}

// GenerateKey creates a new ed25519 key pair.
func GenerateKey() (ed25519.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	return priv, err
}

// WriteKey writes a private key to path with 0600 permissions.
func WriteKey(path, kind string, key ed25519.PrivateKey) error {
	b, _ := json.MarshalIndent(keyFile{Kind: kind, PrivateKey: base64.StdEncoding.EncodeToString(key.Seed())}, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// ReadKey reads a private key written by WriteKey.
func ReadKey(path string) (ed25519.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kf keyFile
	if err := json.Unmarshal(b, &kf); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if kf.Algorithm != "" {
		return nil, fmt.Errorf("%s: an %s key, not ed25519", path, kf.Algorithm)
	}
	seed, err := base64.StdEncoding.DecodeString(kf.PrivateKey)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("%s: bad key", path)
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

// WriteJSON writes v as indented JSON.
func WriteJSON(path string, v any, perm os.FileMode) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), perm)
}

// ReadJSON reads JSON from path into v.
func ReadJSON(path string, v any) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
