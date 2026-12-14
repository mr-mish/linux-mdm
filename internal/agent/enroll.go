// Package agent implements the on-device linux-mdm agent.
package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mr-mish/linux-mdm/internal/pki"
	"github.com/mr-mish/linux-mdm/internal/protocol"
	"github.com/mr-mish/linux-mdm/internal/signing"
)

// pinnedTLS returns a TLS config that trusts the server only if its chain
// contains a CA certificate with the pinned SHA-256 fingerprint and the
// leaf verifies against that CA for the expected host name.
func pinnedTLS(serverName, fingerprint string) *tls.Config {
	cfg := pki.ClientTLS(nil)
	cfg.InsecureSkipVerify = true // replaced by VerifyPeerCertificate below
	cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		var certs []*x509.Certificate
		for _, r := range raw {
			c, err := x509.ParseCertificate(r)
			if err != nil {
				return err
			}
			certs = append(certs, c)
		}
		if len(certs) == 0 {
			return errors.New("server sent no certificate")
		}
		for _, c := range certs {
			if c.IsCA && strings.EqualFold(pki.Fingerprint(c), fingerprint) {
				pool := x509.NewCertPool()
				pool.AddCert(c)
				_, err := certs[0].Verify(x509.VerifyOptions{Roots: pool, DNSName: serverName})
				return err
			}
		}
		return errors.New("server CA does not match the fingerprint in the enrollment string")
	}
	return cfg
}

// Enroll enrolls this device using an enrollment string and writes the
// resulting identity into stateDir.
func Enroll(ctx context.Context, enrollment string, stateDir string, info protocol.DeviceInfo) (*Enrollment, error) {
	ei, err := protocol.ParseEnrollment(enrollment)
	if err != nil {
		return nil, err
	}
	if IsEnrolled(stateDir) {
		if !IsRevoked(stateDir) {
			return nil, fmt.Errorf("already enrolled (state in %s); remove it to re-enroll", stateDir)
		}
		// The server revoked this device, so its identity is useless.
		// Keep it aside rather than deleting it, and start over.
		aside := fmt.Sprintf("%s.revoked-%s", strings.TrimRight(stateDir, "/"), time.Now().UTC().Format("20060102-150405"))
		if err := os.Rename(stateDir, aside); err != nil {
			return nil, fmt.Errorf("move the revoked enrollment aside: %w", err)
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(ei.ServerURL, "/")+"/v1/enroll", nil)
	if err != nil {
		return nil, err
	}
	host := req.URL.Hostname()

	// A server with an ML-DSA-87 device CA puts its fingerprint in the
	// enrollment string; enroll straight onto it.
	key, err := pki.NewDeviceKey(ei.PQCAFingerprint != "")
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: info.Hostname}}, key)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(protocol.EnrollRequest{Token: ei.Token, CSR: csr, Device: info})
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{TLSClientConfig: pinnedTLS(host, ei.CAFingerprint), Proxy: http.ProxyFromEnvironment}}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("contact server: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var pe protocol.Error
		_ = json.NewDecoder(resp.Body).Decode(&pe)
		return nil, fmt.Errorf("enrollment rejected (%s): %s", resp.Status, pe.Message)
	}
	var er protocol.EnrollResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&er); err != nil {
		return nil, fmt.Errorf("decode enrollment response: %w", err)
	}
	ca, err := pki.ParseCertPEM(er.CA)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(pki.Fingerprint(ca), ei.CAFingerprint) {
		return nil, errors.New("server returned a CA that does not match the pinned fingerprint")
	}
	cert, err := pki.ParseCertPEM(er.Certificate)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if len(er.PQCA) > 0 {
		pqCA, err := pki.ParseCertPEM(er.PQCA)
		if err != nil {
			return nil, fmt.Errorf("ML-DSA-87 CA: %w", err)
		}
		if ei.PQCAFingerprint == "" || !strings.EqualFold(pki.Fingerprint384(pqCA), ei.PQCAFingerprint) {
			return nil, errors.New("server returned an ML-DSA-87 CA that does not match the enrollment string")
		}
		pool = x509.NewCertPool()
		pool.AddCert(pqCA)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, fmt.Errorf("device certificate does not verify: %w", err)
	}
	if len(er.RootPublic) != 32 {
		return nil, errors.New("server returned an invalid root public key")
	}
	var pqRoot []byte
	if er.RootEndorsement != nil {
		// Pinned from the start: this device never accepts an
		// ed25519-only bundle.
		if _, err := er.RootEndorsement.Verify(er.RootPublic, er.TenantID); err != nil {
			return nil, fmt.Errorf("server returned an invalid ML-DSA-87 root: %w", err)
		}
		pqRoot = er.RootEndorsement.PQPublicKey
	}

	keyPEM, err := pki.EncodeKeyPEM(key)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stateDir, fileKey), keyPEM, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stateDir, fileCert), er.Certificate, 0o644); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(stateDir, fileCA), er.CA, 0o644); err != nil {
		return nil, err
	}
	if len(er.PQCA) > 0 {
		if err := os.WriteFile(filepath.Join(stateDir, filePQCA), er.PQCA, 0o644); err != nil {
			return nil, err
		}
	}
	e := &Enrollment{
		DeviceID:   er.DeviceID,
		TenantID:   er.TenantID,
		ServerURL:  ei.ServerURL,
		GatewayURL: er.GatewayURL,
		RootPublic: er.RootPublic,
		PQRoot:     pqRoot,
	}
	// Written last: its presence marks a complete enrollment.
	if err := signing.WriteJSON(filepath.Join(stateDir, fileState), e, 0o600); err != nil {
		return nil, err
	}
	return e, nil
}
