package e2e

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/agent"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/signing"
)

// addPQ does what `mdmctl keys pq-init` does: it gives the tenant an
// ML-DSA-87 root and a hybrid signing key. Nodes started afterwards sign
// with it. It returns the old, classical signer.
func (sh *shared) addPQ(t *testing.T) (old *signing.Signer, pqRoot *mldsa.PrivateKey) {
	t.Helper()
	old = sh.signer
	pqRoot, _ = signing.GeneratePQKey()
	sk, _ := signing.GenerateKey()
	cert, err := signing.IssueCert(sh.root, sh.tenant, sk.Public().(ed25519.PublicKey), time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	pqKey, _ := signing.GeneratePQKey()
	if err := cert.CertifyPQ(pqRoot, pqKey.PublicKey()); err != nil {
		t.Fatal(err)
	}
	end, err := signing.Endorse(sh.root, pqRoot, sh.tenant)
	if err != nil {
		t.Fatal(err)
	}
	sh.signer = &signing.Signer{Key: sk, Cert: cert, PQKey: pqKey, Endorsement: end}
	return old, pqRoot
}

// An enrolled device moves to ML-DSA-87 verification when its tenant adds
// an ML-DSA-87 root, without re-enrolling, and can't be moved back.
func TestPQRootPinnedWithoutReenroll(t *testing.T) {
	sh := newShared(t)
	classicalNode := sh.node(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	runCtx, stop := context.WithCancel(ctx)
	d := startDevice(t, runCtx, classicalNode, classicalNode, "pi-1")
	if code := classicalNode.putProfile(t, "baseline", "remediate", "on"); code != http.StatusOK {
		t.Fatalf("put profile: %d", code)
	}
	classicalNode.assign(t, "baseline", "all")
	classicalNode.waitState(t, d.id, protocol.StateApplied, 1)
	if id, _ := agent.LoadIdentity(d.dir); len(id.PQRoot) != 0 {
		t.Fatal("ML-DSA-87 root pinned on a classical tenant")
	}
	stop()
	<-d.runErr

	// The tenant runs pq-init; the server restarts with the hybrid key.
	oldSigner, pqRoot := sh.addPQ(t)
	hybridNode := sh.node(t, nil)
	d = runDevice(t, ctx, d.dir, d.id, hybridNode, "pi-1")
	hybridNode.putProfile(t, "baseline", "remediate", "off")
	hybridNode.waitState(t, d.id, protocol.StateApplied, 2)

	id, err := agent.LoadIdentity(d.dir)
	if err != nil {
		t.Fatal(err)
	}
	if id.PQRootKeyID() != signing.PQKeyID(pqRoot.PublicKey()) {
		t.Fatalf("pinned ML-DSA-87 root %q, want %q", id.PQRootKeyID(), signing.PQKeyID(pqRoot.PublicKey()))
	}
	// A bundle signed with ed25519 only is now refused.
	raw, _ := json.Marshal(oldSigner.Sign([]byte(`{}`)))
	if err := d.engine.Accept(raw); err == nil || !strings.Contains(err.Error(), "ML-DSA-87") {
		t.Fatalf("classical bundle after pinning: %v", err)
	}
}

// A device enrolling with a post-quantum tenant pins both roots at once.
func TestPQEnrollmentPinsBothRoots(t *testing.T) {
	sh := newShared(t)
	_, pqRoot := sh.addPQ(t)
	e := sh.node(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	d := startDevice(t, ctx, e, e, "laptop-1")
	id, err := agent.LoadIdentity(d.dir)
	if err != nil {
		t.Fatal(err)
	}
	if id.PQRootKeyID() != signing.PQKeyID(pqRoot.PublicKey()) {
		t.Fatalf("enrollment pinned %q", id.PQRootKeyID())
	}
	e.putProfile(t, "baseline", "remediate", "on")
	e.assign(t, "baseline", "all")
	e.waitState(t, d.id, protocol.StateApplied, 1)
	var dv server.DeviceView
	e.admin(t, "GET", "/v1/admin/devices/"+d.id, nil, &dv)
	if dv.Crypto.PQRootKeyID != signing.PQKeyID(pqRoot.PublicKey()) {
		t.Fatalf("console shows pinned root %q", dv.Crypto.PQRootKeyID)
	}
}
