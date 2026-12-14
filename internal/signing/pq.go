package signing

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// ML-DSA-87 (FIPS 204, the CNSA 2.0 parameter set) signatures carry a
// context string per purpose, so a signature made for one purpose never
// verifies for another.
const (
	ctxCert        = "linux-mdm signing-cert v2"
	ctxBundle      = "linux-mdm bundle v2"
	ctxEndorsement = "linux-mdm root-endorsement v1"
)

// PQParams is the ML-DSA parameter set used for every post-quantum key.
func PQParams() mldsa.Parameters { return mldsa.MLDSA87() }

// PQKeyID returns a short stable identifier for an ML-DSA public key.
func PQKeyID(pub *mldsa.PublicKey) string {
	sum := sha256.Sum256(pub.Bytes())
	return hex.EncodeToString(sum[:8])
}

// ParsePQPublicKey decodes an ML-DSA-87 public key.
func ParsePQPublicKey(b []byte) (*mldsa.PublicKey, error) {
	pub, err := mldsa.NewPublicKey(PQParams(), b)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-87 public key: %w", err)
	}
	return pub, nil
}

// PQCert is the ML-DSA-87 half of a signing certificate: the ML-DSA-87
// root certifies the ML-DSA-87 signing key together with every field of
// the classical certificate.
type PQCert struct {
	RootKeyID string `json:"root_key_id"`
	KeyID     string `json:"key_id"`
	PublicKey []byte `json:"public_key"`
	Signature []byte `json:"signature,omitempty"`
}

// pqSignedBytes is what the ML-DSA-87 root signs: the whole certificate
// without its two signatures.
func (c *Cert) pqSignedBytes() ([]byte, error) {
	cp := *c
	cp.Signature = nil
	if c.PQ != nil {
		pq := *c.PQ
		pq.Signature = nil
		cp.PQ = &pq
	}
	return json.Marshal(cp)
}

// CertifyPQ adds the ML-DSA-87 half to a certificate: pqRoot certifies
// signingPub. Call it after IssueCert.
func (c *Cert) CertifyPQ(pqRoot *mldsa.PrivateKey, signingPub *mldsa.PublicKey) error {
	c.PQ = &PQCert{
		RootKeyID: PQKeyID(pqRoot.PublicKey()),
		KeyID:     PQKeyID(signingPub),
		PublicKey: signingPub.Bytes(),
	}
	msg, err := c.pqSignedBytes()
	if err != nil {
		return err
	}
	sig, err := pqRoot.Sign(nil, msg, &mldsa.Options{Context: ctxCert})
	if err != nil {
		return err
	}
	c.PQ.Signature = sig
	return nil
}

// VerifyPQ checks the ML-DSA-87 half of the certificate against a pinned
// ML-DSA-87 root and returns the certified signing key. The classical half
// (tenant, validity) is checked by Verify.
func (c *Cert) VerifyPQ(root *mldsa.PublicKey, tenantID string) (*mldsa.PublicKey, error) {
	if c.PQ == nil {
		return nil, errors.New("signing cert has no ML-DSA-87 key, but this device requires one")
	}
	if c.PQ.RootKeyID != PQKeyID(root) {
		return nil, errors.New("signing cert issued by a different ML-DSA-87 root key")
	}
	if c.TenantID != tenantID {
		return nil, fmt.Errorf("signing cert is for tenant %q, not %q", c.TenantID, tenantID)
	}
	msg, err := c.pqSignedBytes()
	if err != nil {
		return nil, err
	}
	if err := mldsa.Verify(root, msg, c.PQ.Signature, &mldsa.Options{Context: ctxCert}); err != nil {
		return nil, errors.New("signing cert ML-DSA-87 signature invalid")
	}
	pub, err := ParsePQPublicKey(c.PQ.PublicKey)
	if err != nil {
		return nil, err
	}
	if c.PQ.KeyID != PQKeyID(pub) {
		return nil, errors.New("signing cert ML-DSA-87 key id mismatch")
	}
	return pub, nil
}

// RootEndorsement is a statement by a tenant's ed25519 root that an
// ML-DSA-87 key is the tenant's post-quantum root. Devices that have
// pinned only the ed25519 root accept it and pin the new root, so
// existing devices gain post-quantum verification without re-enrolling.
// The ML-DSA-87 root signs the same statement, proving it holds the key.
type RootEndorsement struct {
	TenantID    string    `json:"tenant_id"`
	RootKeyID   string    `json:"root_key_id"` // the endorsing ed25519 root
	PQKeyID     string    `json:"pq_key_id"`
	PQPublicKey []byte    `json:"pq_public_key"`
	IssuedAt    time.Time `json:"issued_at"`
	Signature   []byte    `json:"signature,omitempty"`    // ed25519 root
	PQSignature []byte    `json:"pq_signature,omitempty"` // ML-DSA-87 root
}

func (r *RootEndorsement) signedBytes() ([]byte, error) {
	cp := *r
	cp.Signature, cp.PQSignature = nil, nil
	b, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	return append([]byte(ctxEndorsement+"\x00"), b...), nil
}

// Endorse makes the ed25519 root endorse pqRoot for tenantID.
func Endorse(root ed25519.PrivateKey, pqRoot *mldsa.PrivateKey, tenantID string) (*RootEndorsement, error) {
	r := &RootEndorsement{
		TenantID:    tenantID,
		RootKeyID:   KeyID(root.Public().(ed25519.PublicKey)),
		PQKeyID:     PQKeyID(pqRoot.PublicKey()),
		PQPublicKey: pqRoot.PublicKey().Bytes(),
		IssuedAt:    time.Now().UTC().Truncate(time.Second),
	}
	msg, err := r.signedBytes()
	if err != nil {
		return nil, err
	}
	r.Signature = ed25519.Sign(root, msg)
	if r.PQSignature, err = pqRoot.Sign(nil, msg, &mldsa.Options{Context: ctxEndorsement}); err != nil {
		return nil, err
	}
	return r, nil
}

// Verify checks the endorsement against the pinned ed25519 root and
// returns the endorsed ML-DSA-87 root.
func (r *RootEndorsement) Verify(rootPub ed25519.PublicKey, tenantID string) (*mldsa.PublicKey, error) {
	if r.TenantID != tenantID {
		return nil, fmt.Errorf("root endorsement is for tenant %q, not %q", r.TenantID, tenantID)
	}
	if r.RootKeyID != KeyID(rootPub) {
		return nil, errors.New("root endorsement signed by a different root key")
	}
	msg, err := r.signedBytes()
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(rootPub, msg, r.Signature) {
		return nil, errors.New("root endorsement signature invalid")
	}
	pub, err := ParsePQPublicKey(r.PQPublicKey)
	if err != nil {
		return nil, err
	}
	if r.PQKeyID != PQKeyID(pub) {
		return nil, errors.New("root endorsement key id mismatch")
	}
	if err := mldsa.Verify(pub, msg, r.PQSignature, &mldsa.Options{Context: ctxEndorsement}); err != nil {
		return nil, errors.New("root endorsement ML-DSA-87 signature invalid")
	}
	return pub, nil
}

// PQRootKey returns the pinned ML-DSA-87 root, or nil.
func (v *Verifier) PQRootKey() *mldsa.PublicKey {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.PQRoot
}

// pqRoot returns the ML-DSA-87 root that e must verify against: the pinned
// one, or the one e's endorsement introduces if it verifies and is pinned
// successfully. nil means the device stays classical for now.
func (v *Verifier) pqRoot(e *Envelope) (*mldsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.PQRoot != nil || e.Endorsement == nil || v.PinPQRoot == nil {
		return v.PQRoot, nil
	}
	pub, err := e.Endorsement.Verify(v.RootPub, v.TenantID)
	if err != nil {
		return nil, err
	}
	// Check the new chain before pinning, so a broken envelope can't
	// leave the device pinned to a root it then can't use.
	cpub, err := e.Cert.VerifyPQ(pub, v.TenantID)
	if err != nil {
		return nil, err
	}
	if err := mldsa.Verify(cpub, e.Payload, e.PQSignature, &mldsa.Options{Context: ctxBundle}); err != nil {
		return nil, errors.New("bundle ML-DSA-87 signature invalid")
	}
	if err := v.PinPQRoot(e.Endorsement); err != nil {
		return nil, fmt.Errorf("pin ML-DSA-87 root: %w", err)
	}
	v.PQRoot = pub
	return pub, nil
}

// --- ML-DSA-87 key files ---

// GeneratePQKey creates a new ML-DSA-87 key.
func GeneratePQKey() (*mldsa.PrivateKey, error) { return mldsa.GenerateKey(PQParams()) }

// WritePQKey writes an ML-DSA-87 private key (its 32-byte seed) to path
// with 0600 permissions.
func WritePQKey(path, kind string, key *mldsa.PrivateKey) error {
	b, _ := json.MarshalIndent(keyFile{Kind: kind, Algorithm: "ML-DSA-87", PrivateKey: base64.StdEncoding.EncodeToString(key.Bytes())}, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// ReadPQKey reads a key written by WritePQKey.
func ReadPQKey(path string) (*mldsa.PrivateKey, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var kf keyFile
	if err := json.Unmarshal(b, &kf); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if kf.Algorithm != "ML-DSA-87" {
		return nil, fmt.Errorf("%s: not an ML-DSA-87 key", path)
	}
	seed, err := base64.StdEncoding.DecodeString(kf.PrivateKey)
	if err != nil || len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("%s: bad key", path)
	}
	return mldsa.NewPrivateKey(PQParams(), seed)
}

// PQKeyFromSeed rebuilds an ML-DSA-87 key from its seed.
func PQKeyFromSeed(seed []byte) (*mldsa.PrivateKey, error) {
	return mldsa.NewPrivateKey(PQParams(), seed)
}
