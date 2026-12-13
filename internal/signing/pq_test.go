package signing

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"
)

type pqSetup struct {
	root   ed25519.PrivateKey
	pqRoot *mldsa.PrivateKey
	signer *Signer
}

func (p *pqSetup) rootPub() ed25519.PublicKey { return p.root.Public().(ed25519.PublicKey) }

// hybrid makes a tenant with both roots and a hybrid signer.
func hybrid(t *testing.T) *pqSetup {
	t.Helper()
	root, s := setup(t)
	pqRoot, err := GeneratePQKey()
	if err != nil {
		t.Fatal(err)
	}
	pqKey, _ := GeneratePQKey()
	if err := s.Cert.CertifyPQ(pqRoot, pqKey.PublicKey()); err != nil {
		t.Fatal(err)
	}
	end, err := Endorse(root, pqRoot, "t1")
	if err != nil {
		t.Fatal(err)
	}
	s.PQKey, s.Endorsement = pqKey, end
	return &pqSetup{root: root, pqRoot: pqRoot, signer: s}
}

func TestHybridSignAndOpen(t *testing.T) {
	p := hybrid(t)
	v := &Verifier{RootPub: p.rootPub(), TenantID: "t1", PQRoot: p.pqRoot.PublicKey()}
	got, err := v.Open(p.signer.Sign([]byte("hello")))
	if err != nil || string(got) != "hello" {
		t.Fatalf("open: %q %v", got, err)
	}
}

// legacyCert is the certificate as agents before 0.13 decode it.
type legacyCert struct {
	TenantID  string            `json:"tenant_id"`
	KeyID     string            `json:"key_id"`
	PublicKey ed25519.PublicKey `json:"public_key"`
	NotBefore time.Time         `json:"not_before"`
	NotAfter  time.Time         `json:"not_after"`
	RootKeyID string            `json:"root_key_id"`
	Signature []byte            `json:"signature,omitempty"`
}

// Agents that predate ML-DSA-87 must keep accepting hybrid envelopes:
// they decode the JSON into the old structs and check ed25519 only.
func TestHybridEnvelopeVerifiesForOldAgents(t *testing.T) {
	p := hybrid(t)
	raw, _ := json.Marshal(p.signer.Sign([]byte("hello")))
	var old struct {
		Payload   []byte      `json:"payload"`
		Signature []byte      `json:"signature"`
		Cert      *legacyCert `json:"cert"`
	}
	if err := json.Unmarshal(raw, &old); err != nil {
		t.Fatal(err)
	}
	c := *old.Cert
	c.Signature = nil
	b, _ := json.Marshal(c)
	if !ed25519.Verify(p.rootPub(), append([]byte("linux-mdm signing-cert v1\x00"), b...), old.Cert.Signature) {
		t.Fatal("old agents would reject the hybrid certificate")
	}
	if !ed25519.Verify(old.Cert.PublicKey, append([]byte("linux-mdm bundle v1\x00"), old.Payload...), old.Signature) {
		t.Fatal("old agents would reject the hybrid envelope")
	}
}

func TestPinnedDeviceRejectsDowngrade(t *testing.T) {
	p := hybrid(t)
	v := &Verifier{RootPub: p.rootPub(), TenantID: "t1", PQRoot: p.pqRoot.PublicKey()}

	noPQSig := p.signer.Sign([]byte("x"))
	noPQSig.PQSignature = nil
	noPQCert := p.signer.Sign([]byte("x"))
	cp := *noPQCert.Cert
	cp.PQ = nil
	noPQCert.Cert = &cp
	classical := &Signer{Key: p.signer.Key, Cert: &cp}
	tampered := p.signer.Sign([]byte("x"))
	tampered.PQSignature[10] ^= 1
	otherPQRoot, _ := GeneratePQKey()

	cases := map[string]struct {
		v *Verifier
		e *Envelope
	}{
		"ML-DSA signature stripped":   {v, noPQSig},
		"ML-DSA cert half stripped":   {v, noPQCert},
		"classical-only signer":       {v, classical.Sign([]byte("x"))},
		"ML-DSA signature tampered":   {v, tampered},
		"different ML-DSA root":       {&Verifier{RootPub: p.rootPub(), TenantID: "t1", PQRoot: otherPQRoot.PublicKey()}, p.signer.Sign([]byte("x"))},
		"ed25519 still checked first": {&Verifier{RootPub: ed25519.PublicKey(make([]byte, 32)), TenantID: "t1", PQRoot: p.pqRoot.PublicKey()}, p.signer.Sign([]byte("x"))},
	}
	for name, c := range cases {
		if _, err := c.v.Open(c.e); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestEndorsementPinsRoot(t *testing.T) {
	p := hybrid(t)
	var pinned *RootEndorsement
	v := &Verifier{RootPub: p.rootPub(), TenantID: "t1", PinPQRoot: func(e *RootEndorsement) error { pinned = e; return nil }}

	// A classical envelope is fine while nothing is pinned.
	classical := &Signer{Key: p.signer.Key, Cert: &Cert{}}
	*classical.Cert = *p.signer.Cert
	classical.Cert.PQ = nil
	if _, err := v.Open(classical.Sign([]byte("x"))); err != nil {
		t.Fatalf("classical before pinning: %v", err)
	}
	if _, err := v.Open(p.signer.Sign([]byte("x"))); err != nil {
		t.Fatalf("hybrid with endorsement: %v", err)
	}
	if pinned == nil || v.PQRootKey() == nil || !v.PQRootKey().Equal(p.pqRoot.PublicKey()) {
		t.Fatal("ML-DSA-87 root not pinned")
	}
	// From now on there is no way back.
	if _, err := v.Open(classical.Sign([]byte("x"))); err == nil {
		t.Fatal("classical envelope accepted after pinning")
	}
}

func TestBadEndorsementNotPinned(t *testing.T) {
	p := hybrid(t)
	otherRoot, _ := GenerateKey()
	forged, _ := Endorse(otherRoot, p.pqRoot, "t1")
	wrongTenant, _ := Endorse(p.root, p.pqRoot, "t2")
	attackerPQ, _ := GeneratePQKey()
	swapped := *p.signer.Endorsement
	swapped.PQPublicKey = attackerPQ.PublicKey().Bytes()
	swapped.PQKeyID = PQKeyID(attackerPQ.PublicKey())

	for name, end := range map[string]*RootEndorsement{"other root": forged, "other tenant": wrongTenant, "swapped key": &swapped} {
		pinCalled := false
		v := &Verifier{RootPub: p.rootPub(), TenantID: "t1", PinPQRoot: func(*RootEndorsement) error { pinCalled = true; return nil }}
		e := p.signer.Sign([]byte("x"))
		e.Endorsement = end
		if _, err := v.Open(e); err == nil || pinCalled || v.PQRootKey() != nil {
			t.Errorf("%s: accepted or pinned (err %v)", name, err)
		}
	}
}

func TestPQKeyFiles(t *testing.T) {
	k, _ := GeneratePQKey()
	p := filepath.Join(t.TempDir(), "k.json")
	if err := WritePQKey(p, "root", k); err != nil {
		t.Fatal(err)
	}
	got, err := ReadPQKey(p)
	if err != nil || !got.Equal(k) {
		t.Fatalf("round trip: %v", err)
	}
	// An ML-DSA seed is also 32 bytes: it must not load as ed25519.
	if _, err := ReadKey(p); err == nil {
		t.Fatal("ML-DSA-87 key read as ed25519")
	}
	ed, _ := GenerateKey()
	p2 := filepath.Join(t.TempDir(), "ed.json")
	WriteKey(p2, "root", ed)
	if _, err := ReadPQKey(p2); err == nil {
		t.Fatal("ed25519 key read as ML-DSA-87")
	}
}
