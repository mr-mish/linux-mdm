package signing

import (
	"crypto/ed25519"
	"path/filepath"
	"testing"
	"time"
)

func setup(t *testing.T) (ed25519.PrivateKey, *Signer) {
	t.Helper()
	root, _ := GenerateKey()
	sk, _ := GenerateKey()
	now := time.Now()
	cert, err := IssueCert(root, "t1", sk.Public().(ed25519.PublicKey), now.Add(-time.Hour), now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	return root, &Signer{Key: sk, Cert: cert}
}

func TestSignAndOpen(t *testing.T) {
	root, s := setup(t)
	v := &Verifier{RootPub: root.Public().(ed25519.PublicKey), TenantID: "t1"}
	got, err := v.Open(s.Sign([]byte("hello")))
	if err != nil || string(got) != "hello" {
		t.Fatalf("open: %q %v", got, err)
	}
}

func TestRejects(t *testing.T) {
	root, s := setup(t)
	rootPub := root.Public().(ed25519.PublicKey)
	otherRoot, _ := GenerateKey()

	tampered := s.Sign([]byte("hello"))
	tampered.Payload = []byte("HELLO")

	cases := map[string]struct {
		v *Verifier
		e *Envelope
	}{
		"tampered payload": {&Verifier{RootPub: rootPub, TenantID: "t1"}, tampered},
		"wrong root":       {&Verifier{RootPub: otherRoot.Public().(ed25519.PublicKey), TenantID: "t1"}, s.Sign([]byte("x"))},
		"wrong tenant":     {&Verifier{RootPub: rootPub, TenantID: "t2"}, s.Sign([]byte("x"))},
		"expired":          {&Verifier{RootPub: rootPub, TenantID: "t1", Now: func() time.Time { return time.Now().Add(48 * time.Hour) }}, s.Sign([]byte("x"))},
		"revoked":          {&Verifier{RootPub: rootPub, TenantID: "t1", RevokedKeyIDs: map[string]bool{s.Cert.KeyID: true}}, s.Sign([]byte("x"))},
		"unsigned":         {&Verifier{RootPub: rootPub, TenantID: "t1"}, &Envelope{Payload: []byte("x")}},
	}
	for name, c := range cases {
		if _, err := c.v.Open(c.e); err == nil {
			t.Errorf("%s: expected rejection", name)
		}
	}
}

func TestRotationWithoutReenroll(t *testing.T) {
	root, old := setup(t)
	v := &Verifier{RootPub: root.Public().(ed25519.PublicKey), TenantID: "t1"}
	newKey, _ := GenerateKey()
	cert, _ := IssueCert(root, "t1", newKey.Public().(ed25519.PublicKey), time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	rotated := &Signer{Key: newKey, Cert: cert}
	v.RevokedKeyIDs = map[string]bool{old.Cert.KeyID: true}
	if _, err := v.Open(rotated.Sign([]byte("x"))); err != nil {
		t.Fatalf("rotated key rejected: %v", err)
	}
	if _, err := v.Open(old.Sign([]byte("x"))); err == nil {
		t.Fatal("revoked old key accepted")
	}
}

func TestKeyFileRoundTrip(t *testing.T) {
	k, _ := GenerateKey()
	p := filepath.Join(t.TempDir(), "k.json")
	if err := WriteKey(p, "root", k); err != nil {
		t.Fatal(err)
	}
	got, err := ReadKey(p)
	if err != nil || !got.Equal(k) {
		t.Fatalf("round trip failed: %v", err)
	}
}
