package keys

import (
	"crypto/ed25519"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/signing"
)

func TestIssueAndLoad(t *testing.T) {
	dir := t.TempDir()
	root, _ := signing.GenerateKey()
	first, err := IssueSigningKey(root, "default", dir, time.Hour)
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
	second, _ := IssueSigningKey(root, "default", dir, time.Hour)
	k2, _ := LoadServer(dir)
	if first.KeyID == second.KeyID || k2.Signer.Cert.KeyID != second.KeyID || !k2.Root.PublicKey.Equal(root.Public().(ed25519.PublicKey)) {
		t.Fatal("rotation did not replace the signing key")
	}
}
