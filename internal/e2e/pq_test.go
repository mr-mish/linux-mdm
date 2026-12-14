package e2e

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/mr-mish/linux-mdm/internal/agent"
	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/server"
	"github.com/mr-mish/linux-mdm/internal/signing"
	"github.com/mr-mish/linux-mdm/internal/store"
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

// serverChain dials e and returns the key algorithm of the server
// certificate, offering the post-quantum ALPN if alpn is set.
func serverChain(t *testing.T, e *env, alpn bool) string {
	t.Helper()
	cfg := pki.ClientTLS(nil)
	cfg.InsecureSkipVerify = true
	if alpn {
		cfg.NextProtos = []string{pki.ALPNPostQuantum}
	}
	conn, err := tls.Dial("tcp", strings.TrimPrefix(e.url, "https://"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return pki.KeyAlgorithm(conn.ConnectionState().PeerCertificates[0])
}

// waitCrypto waits until the console shows the device's certificates as
// want (device, server).
func waitCrypto(t *testing.T, e *env, deviceID, device, server string) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var dv struct {
		Crypto store.CryptoPosture `json:"crypto"`
	}
	for time.Now().Before(deadline) {
		e.admin(t, "GET", "/v1/admin/devices/"+deviceID, nil, &dv)
		if dv.Crypto.CertAlgorithm == device && dv.Crypto.ServerCertAlgorithm == server {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("device %s certificates: device %q server %q, want %q and %q", deviceID, dv.Crypto.CertAlgorithm, dv.Crypto.ServerCertAlgorithm, device, server)
}

// An enrolled device moves to an ML-DSA-87 certificate and the server's
// ML-DSA-87 chain once the server has an ML-DSA-87 CA, without
// re-enrolling. Clients that don't ask keep getting the ECDSA chain.
func TestPQDeviceCertWithoutReenroll(t *testing.T) {
	sh := newShared(t)
	classical := sh.node(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	runCtx, stop := context.WithCancel(ctx)
	d := startDevice(t, runCtx, classical, classical, "vm-1")
	waitCrypto(t, classical, d.id, "ECDSA P-256", "ECDSA P-256")
	if id, _ := agent.LoadIdentity(d.dir); id.PQCA != nil {
		t.Fatal("ML-DSA-87 CA trusted without a server that has one")
	}
	stop()
	<-d.runErr

	// The server is upgraded and creates its ML-DSA-87 device CA.
	var err error
	if sh.pqca, err = pki.NewPQCA("test PQ CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	upgraded := sh.node(t, nil)
	if got := serverChain(t, upgraded, false); got != "ECDSA P-256" {
		t.Fatalf("server chain without ALPN: %s", got)
	}
	if got := serverChain(t, upgraded, true); got != "ML-DSA-87" {
		t.Fatalf("server chain with ALPN: %s", got)
	}

	d = runDevice(t, ctx, d.dir, d.id, upgraded, "vm-1")
	waitCrypto(t, upgraded, d.id, "ML-DSA-87", "ML-DSA-87")
	id, err := agent.LoadIdentity(d.dir)
	if err != nil {
		t.Fatal(err)
	}
	if id.PQCA == nil || !id.PQCA.Equal(sh.pqca.Cert) {
		t.Fatal("pq-ca.crt not saved")
	}
	// Still managed.
	upgraded.putProfile(t, "baseline", "remediate", "on")
	upgraded.assign(t, "baseline", "all")
	upgraded.waitState(t, d.id, protocol.StateApplied, 1)

	var audit []store.AuditEntry
	if code := upgraded.admin(t, "GET", "/v1/admin/audit", nil, &audit); code != http.StatusOK {
		t.Fatalf("audit: %d", code)
	}
	if !slices.ContainsFunc(audit, func(a store.AuditEntry) bool { return a.Action == "device.rekeyed" && a.Target == d.id }) {
		t.Fatal("no device.rekeyed audit entry")
	}

	// The re-key is one-way: with an ML-DSA-87 certificate the server
	// refuses another command-less renewal.
	key, _ := pki.NewDeviceKey(true)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	pool := x509.NewCertPool()
	pool.AddCert(sh.ca.Cert)
	cfg := pki.ClientTLS(pool)
	cfg.Certificates = []tls.Certificate{id.TLSCert}
	body, _ := json.Marshal(protocol.RenewRequest{PQ: true, CSR: csr})
	resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}).Post(upgraded.url+"/v1/renew", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("second re-key: %s", resp.Status)
	}
}

// A device enrolling with a server that has an ML-DSA-87 CA gets an
// ML-DSA-87 certificate straight away, pinned by the enrollment string.
func TestPQEnrollmentGetsMLDSACert(t *testing.T) {
	sh := newShared(t)
	var err error
	if sh.pqca, err = pki.NewPQCA("test PQ CA", time.Hour); err != nil {
		t.Fatal(err)
	}
	e := sh.node(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// A string whose ML-DSA-87 fingerprint does not match is refused.
	ei, err := protocol.ParseEnrollment(e.token(t))
	if err != nil {
		t.Fatal(err)
	}
	if ei.PQCAFingerprint != pki.Fingerprint384(sh.pqca.Cert) {
		t.Fatalf("enrollment string carries %q", ei.PQCAFingerprint)
	}
	ei.PQCAFingerprint = strings.Repeat("0", 96)
	if _, err := agent.Enroll(ctx, ei.Encode(), t.TempDir(), info("x", "debian", "arm64")()); err == nil || !strings.Contains(err.Error(), "ML-DSA-87 CA") {
		t.Fatalf("enroll with a wrong ML-DSA-87 fingerprint: %v", err)
	}

	d := startDevice(t, ctx, e, e, "laptop-2")
	id, err := agent.LoadIdentity(d.dir)
	if err != nil {
		t.Fatal(err)
	}
	if id.PQCA == nil || pki.KeyAlgorithm(id.TLSCert.Leaf) != "ML-DSA-87" {
		t.Fatalf("enrolled without an ML-DSA-87 certificate (pq ca %v)", id.PQCA != nil)
	}
	waitCrypto(t, e, d.id, "ML-DSA-87", "ML-DSA-87")

	// A re-enroll command keeps it on ML-DSA-87.
	serialBefore := id.TLSCert.Leaf.SerialNumber.Text(16)
	if c := e.waitCommand(t, d.id, e.action(t, d.id, store.ActionReenroll).ID); c.State != store.CmdSucceeded {
		t.Fatalf("reenroll: %+v", c)
	}
	// The server marks the command done before the agent has written its
	// new key and certificate, so wait for both files.
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		id, err = agent.LoadIdentity(d.dir)
		if err == nil && sh.pqca.Issued(id.TLSCert.Leaf) && id.TLSCert.Leaf.SerialNumber.Text(16) != serialBefore {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("identity after reenroll: %v", err)
		}
	}
	if pki.KeyAlgorithm(id.TLSCert.Leaf) != "ML-DSA-87" {
		t.Fatalf("re-enrolled with %s", pki.KeyAlgorithm(id.TLSCert.Leaf))
	}
	time.Sleep(2500 * time.Millisecond)
	e.waitOnline(t, d.id, true)
}
