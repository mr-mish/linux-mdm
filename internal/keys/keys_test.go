package keys

import (
	"crypto/ed25519"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/signing"
)

func TestIssueAndLoad(t *testing.T) {
	dir := t.TempDir()
	root, _ := signing.GenerateKey()
	first, err := IssueSigningKey(root, nil, "default", dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	k, err := LoadServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.Signer.Cert.Verify(k.Root.PublicKey, "default", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Rotation replaces the signing key; the root stays the same.
	second, _ := IssueSigningKey(root, nil, "default", dir, time.Hour)
	k2, _ := LoadServer(dir)
	if first.KeyID == second.KeyID || k2.Signer.Cert.KeyID != second.KeyID || !k2.Root.PublicKey.Equal(root.Public().(ed25519.PublicKey)) {
		t.Fatal("rotation did not replace the signing key")
	}
}

func TestPQIssueLoadAndGuard(t *testing.T) {
	dir := t.TempDir()
	root, _ := signing.GenerateKey()
	// A classical tenant first, as every tenant before 0.13 is.
	if _, err := IssueSigningKey(root, nil, "default", dir, time.Hour); err != nil {
		t.Fatal(err)
	}
	if k, _ := LoadServer(dir); k.PostQuantum() {
		t.Fatal("classical tenant loaded as post-quantum")
	}
	// pq-init: the ML-DSA-87 root joins.
	pqRoot, _ := signing.GeneratePQKey()
	cert, err := IssueSigningKey(root, pqRoot, "default", dir, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	k, err := LoadServer(dir)
	if err != nil {
		t.Fatal(err)
	}
	if !k.PostQuantum() || k.Signer.Cert.PQ.RootKeyID != signing.PQKeyID(pqRoot.PublicKey()) || cert.PQ == nil {
		t.Fatalf("post-quantum keys not loaded: %+v", k.Signer.Cert.PQ)
	}
	// The signer's envelopes verify for a device that pinned the new root.
	v := &signing.Verifier{RootPub: k.Root.PublicKey, TenantID: "default", PQRoot: pqRoot.PublicKey()}
	if _, err := v.Open(k.Signer.Sign([]byte("x"))); err != nil {
		t.Fatal(err)
	}
	// Rotating without the ML-DSA-87 root is refused.
	if _, err := IssueSigningKey(root, nil, "default", dir, time.Hour); err == nil {
		t.Fatal("rotation dropped the ML-DSA-87 root")
	}
	// A server key directory whose ML-DSA-87 key was lost doesn't load.
	os.Remove(filepath.Join(dir, PQSigningKeyFile))
	if _, err := LoadServer(dir); err == nil {
		t.Fatal("loaded a post-quantum certificate without its key")
	}
}

func TestReadPQRootBeside(t *testing.T) {
	dir := t.TempDir()
	if k, err := ReadPQRootBeside(filepath.Join(dir, RootKeyFile)); k != nil || err != nil {
		t.Fatalf("no file: %v %v", k, err)
	}
	pq, _ := signing.GeneratePQKey()
	signing.WritePQKey(filepath.Join(dir, PQRootKeyFile), "root", pq)
	k, err := ReadPQRootBeside(filepath.Join(dir, RootKeyFile))
	if err != nil || !k.Equal(pq) {
		t.Fatalf("read back: %v", err)
	}
}
