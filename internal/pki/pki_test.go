package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"testing"
	"time"
)

func TestDeviceCSRSubjectIsForced(t *testing.T) {
	ca, err := NewCA("test", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "evil-admin"}}, key)
	cert, err := ca.SignDeviceCSR(csr, "dev-123", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if cert.Subject.CommonName != "dev-123" {
		t.Fatalf("subject not forced: %q", cert.Subject.CommonName)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestLoadOrCreateCAPersists(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreateCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if a.Fingerprint() != b.Fingerprint() {
		t.Fatal("CA changed between loads")
	}
}

// The ML-DSA-87 CA issues ML-DSA-87 server and device certificates, and
// TLS 1.3 works over them in both directions.
func TestPQCAMutualTLS(t *testing.T) {
	ca, err := NewPQCA("test PQ CA", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.PostQuantum() || KeyAlgorithm(ca.Cert) != "ML-DSA-87" {
		t.Fatalf("CA key %s", KeyAlgorithm(ca.Cert))
	}
	srvCert, err := ca.IssueServerCert([]string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if KeyAlgorithm(srvCert.Leaf) != "ML-DSA-87" {
		t.Fatalf("server key %s", KeyAlgorithm(srvCert.Leaf))
	}
	key, _ := NewDeviceKey(true)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if !CSRPostQuantum(csr) {
		t.Fatal("ML-DSA CSR not recognised")
	}
	devCert, err := ca.SignDeviceCSR(csr, "dev-1", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.Issued(devCert) {
		t.Fatal("Issued = false for its own certificate")
	}
	other, _ := NewCA("other", time.Hour)
	if other.Issued(devCert) {
		t.Fatal("Issued = true for another CA's certificate")
	}

	srvCfg := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{srvCert}, ClientCAs: ca.Pool(), ClientAuth: tls.RequireAndVerifyClientCert, CurvePreferences: ServerCurves}
	cliCfg := ClientTLS(ca.Pool())
	cliCfg.ServerName = "127.0.0.1"
	cliCfg.Certificates = []tls.Certificate{{Certificate: [][]byte{devCert.Raw}, PrivateKey: key, Leaf: devCert}}
	got, err := handshake(t, srvCfg, cliCfg)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.PeerCertificates) == 0 || KeyAlgorithm(got.PeerCertificates[0]) != "ML-DSA-87" {
		t.Fatal("server did not see the ML-DSA-87 device certificate")
	}
}

func TestLoadOrCreatePQCAPersists(t *testing.T) {
	dir := t.TempDir()
	a, err := LoadOrCreatePQCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := LoadOrCreatePQCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	if Fingerprint384(a.Cert) != Fingerprint384(b.Cert) || len(Fingerprint384(a.Cert)) != 96 || !b.PostQuantum() {
		t.Fatal("ML-DSA-87 CA changed between loads")
	}
	// The ECDSA CA in the same directory is a different file.
	ec, err := LoadOrCreateCA(dir)
	if err != nil || ec.PostQuantum() {
		t.Fatalf("ECDSA CA: %v", err)
	}
}
