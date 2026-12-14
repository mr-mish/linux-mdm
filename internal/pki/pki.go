// Package pki manages the device certificate authority used for mTLS
// between agents and the server.
package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// CA is a certificate authority that issues device and server certificates.
type CA struct {
	Cert *x509.Certificate
	Key  crypto.Signer
}

func serial() (*big.Int, error) {
	return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
}

// NewCA creates a self-signed ECDSA P-256 CA.
func NewCA(commonName string, validFor time.Duration) (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	return newCA(commonName, validFor, key)
}

// NewPQCA creates a self-signed ML-DSA-87 CA. Its server and device
// certificates use ML-DSA-87 keys too.
func NewPQCA(commonName string, validFor time.Duration) (*CA, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	return newCA(commonName, validFor, key)
}

// PostQuantum reports whether the CA signs with ML-DSA.
func (ca *CA) PostQuantum() bool {
	_, ok := ca.Key.(*mldsa.PrivateKey)
	return ok
}

// newLeafKey makes a key for a certificate this CA issues: ML-DSA-87
// under an ML-DSA CA, ECDSA P-256 otherwise.
func (ca *CA) newLeafKey() (crypto.Signer, error) {
	if ca.PostQuantum() {
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

func newCA(commonName string, validFor time.Duration, key crypto.Signer) (*CA, error) {
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"linux-mdm"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(validFor),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &CA{Cert: cert, Key: key}, nil
}

// Fingerprint returns the hex SHA-256 of the CA certificate. Agents pin
// it from the enrollment string before trusting the server.
func (ca *CA) Fingerprint() string { return Fingerprint(ca.Cert) }

// Fingerprint returns the hex SHA-256 of a certificate's DER bytes.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// Fingerprint384 returns the hex SHA-384 of a certificate's DER bytes. It
// pins the ML-DSA-87 device CA in enrollment strings.
func Fingerprint384(c *x509.Certificate) string {
	sum := sha512.Sum384(c.Raw)
	return hex.EncodeToString(sum[:])
}

// IssueServerCert issues a TLS server certificate for the given DNS names
// and IP addresses.
func (ca *CA) IssueServerCert(hosts []string, validFor time.Duration) (tls.Certificate, error) {
	key, err := ca.newLeafKey()
	if err != nil {
		return tls.Certificate{}, err
	}
	sn, err := serial()
	if err != nil {
		return tls.Certificate{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: "linux-mdm server"},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(validFor),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else if h != "" {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, key.Public(), ca.Key)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, ca.Cert.Raw}, PrivateKey: key, Leaf: leaf}, nil
}

// NewDeviceKey makes a device key: ML-DSA-87 when pq is set, otherwise
// ECDSA P-256.
func NewDeviceKey(pq bool) (crypto.Signer, error) {
	if pq {
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// CSRPostQuantum reports whether a DER certificate request is for an
// ML-DSA key.
func CSRPostQuantum(der []byte) bool {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return false
	}
	_, ok := csr.PublicKey.(*mldsa.PublicKey)
	return ok
}

// SignDeviceCSR issues a client certificate for a device. The subject is
// forced to the server-assigned device ID; nothing from the CSR subject
// is trusted.
func (ca *CA) SignDeviceCSR(csrDER []byte, deviceID string, validFor time.Duration) (*x509.Certificate, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature: %w", err)
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: sn,
		Subject:      pkix.Name{CommonName: deviceID, Organization: []string{"linux-mdm device"}},
		NotBefore:    now.Add(-5 * time.Minute),
		NotAfter:     now.Add(validFor),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Cert, csr.PublicKey, ca.Key)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

// Issued reports whether c was signed by this CA.
func (ca *CA) Issued(c *x509.Certificate) bool {
	return c != nil && c.CheckSignatureFrom(ca.Cert) == nil
}

// Pool returns a cert pool containing only this CA.
func (ca *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.Cert)
	return p
}

// --- persistence ---

// EncodeCertPEM encodes a certificate as PEM.
func EncodeCertPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// ParseCertPEM decodes the first certificate in PEM data.
func ParseCertPEM(b []byte) (*x509.Certificate, error) {
	blk, _ := pem.Decode(b)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, errors.New("no PEM certificate found")
	}
	return x509.ParseCertificate(blk.Bytes)
}

// EncodeKeyPEM encodes a private key as PKCS#8 PEM.
func EncodeKeyPEM(k crypto.Signer) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// ParseKeyPEM decodes a PKCS#8 PEM private key.
func ParseKeyPEM(b []byte) (crypto.Signer, error) {
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("no PEM key found")
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, errors.New("key is not a signer")
	}
	return s, nil
}

// LoadOrCreateCA loads the ECDSA device CA (ca.crt/ca.key) from dir,
// creating it if absent.
func LoadOrCreateCA(dir string) (*CA, error) {
	return loadOrCreate(dir, "ca", func() (*CA, error) { return NewCA("linux-mdm device CA", 10*365*24*time.Hour) })
}

// LoadOrCreatePQCA loads the ML-DSA-87 device CA (pq-ca.crt/pq-ca.key)
// from dir, creating it if absent.
func LoadOrCreatePQCA(dir string) (*CA, error) {
	ca, err := loadOrCreate(dir, "pq-ca", func() (*CA, error) {
		return NewPQCA("linux-mdm device CA (ML-DSA-87)", 10*365*24*time.Hour)
	})
	if err == nil && !ca.PostQuantum() {
		return nil, errors.New("pq-ca.key is not an ML-DSA key")
	}
	return ca, err
}

func loadOrCreate(dir, name string, create func() (*CA, error)) (*CA, error) {
	certPath, keyPath := filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if cb, err := os.ReadFile(certPath); err == nil {
		kb, err := os.ReadFile(keyPath)
		if err != nil {
			return nil, err
		}
		cert, err := ParseCertPEM(cb)
		if err != nil {
			return nil, err
		}
		key, err := ParseKeyPEM(kb)
		if err != nil {
			return nil, err
		}
		return &CA{Cert: cert, Key: key}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ca, err := create()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	kb, err := EncodeKeyPEM(ca.Key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, kb, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(certPath, EncodeCertPEM(ca.Cert), 0o644); err != nil {
		return nil, err
	}
	return ca, nil
}
