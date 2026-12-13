// Package keys lays out the signing-key files produced by `mdmctl keys`
// and read by the server.
//
//	<dir>/root/root.key               offline ed25519 root private key (keep off the server)
//	<dir>/root/root-pq.key            offline ML-DSA-87 root private key (keep off the server)
//	<dir>/server/signing.key          online ed25519 signing private key
//	<dir>/server/signing-pq.key       online ML-DSA-87 signing private key
//	<dir>/server/signing.cert.json    root-issued certificate for the signing keys
//	<dir>/server/root.pub.json        root public key, handed to devices
//	<dir>/server/root-endorsement.json the ed25519 root's endorsement of the
//	                                  ML-DSA-87 root, handed to devices
//
// The ML-DSA-87 files are absent for a tenant that has not run
// `mdmctl keys pq-init`; such a tenant signs with ed25519 only.
package keys

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/mr-mish/linux-mdm/internal/signing"
)

// File names.
const (
	RootKeyFile      = "root.key"
	PQRootKeyFile    = "root-pq.key"
	SigningKeyFile   = "signing.key"
	PQSigningKeyFile = "signing-pq.key"
	CertFile         = "signing.cert.json"
	RootPublicFile   = "root.pub.json"
	EndorsementFile  = "root-endorsement.json"
)

// ServerFiles lists the files of a server key directory that exist for a
// tenant with (pq) or without an ML-DSA-87 root.
func ServerFiles(pq bool) []string {
	if pq {
		return []string{SigningKeyFile, PQSigningKeyFile, CertFile, RootPublicFile, EndorsementFile}
	}
	return []string{SigningKeyFile, CertFile, RootPublicFile}
}

// RootPublic is the on-disk form of the tenant root public key.
type RootPublic struct {
	TenantID  string            `json:"tenant_id"`
	KeyID     string            `json:"key_id"`
	PublicKey ed25519.PublicKey `json:"public_key"`
}

// ServerKeys are the keys the server needs.
type ServerKeys struct {
	Signer *signing.Signer
	Root   RootPublic
}

// PostQuantum reports whether the server signs with ML-DSA-87 too.
func (k *ServerKeys) PostQuantum() bool { return k.Signer.PQKey != nil }

// LoadServer reads the server key directory.
func LoadServer(dir string) (*ServerKeys, error) {
	key, err := signing.ReadKey(filepath.Join(dir, SigningKeyFile))
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	var cert signing.Cert
	if err := signing.ReadJSON(filepath.Join(dir, CertFile), &cert); err != nil {
		return nil, fmt.Errorf("signing cert: %w", err)
	}
	var root RootPublic
	if err := signing.ReadJSON(filepath.Join(dir, RootPublicFile), &root); err != nil {
		return nil, fmt.Errorf("root public key: %w", err)
	}
	if !cert.PublicKey.Equal(key.Public()) {
		return nil, fmt.Errorf("%s does not match %s", CertFile, SigningKeyFile)
	}
	k := &ServerKeys{Signer: &signing.Signer{Key: key, Cert: &cert}, Root: root}
	if cert.PQ == nil {
		return k, nil
	}
	pqKey, err := signing.ReadPQKey(filepath.Join(dir, PQSigningKeyFile))
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-87 signing key (the certificate has one): %w", err)
	}
	pqPub, err := signing.ParsePQPublicKey(cert.PQ.PublicKey)
	if err != nil {
		return nil, err
	}
	if !pqPub.Equal(pqKey.PublicKey()) {
		return nil, fmt.Errorf("%s does not match %s", CertFile, PQSigningKeyFile)
	}
	var end signing.RootEndorsement
	if err := signing.ReadJSON(filepath.Join(dir, EndorsementFile), &end); err != nil {
		return nil, fmt.Errorf("root endorsement: %w", err)
	}
	pqRoot, err := end.Verify(root.PublicKey, root.TenantID)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", EndorsementFile, err)
	}
	if _, err := cert.VerifyPQ(pqRoot, root.TenantID); err != nil {
		return nil, fmt.Errorf("%s: %w", CertFile, err)
	}
	k.Signer.PQKey, k.Signer.Endorsement = pqKey, &end
	return k, nil
}

// IssueSigningKey creates a new signing key certified by root and writes
// it into serverDir, replacing any previous signing key. With pqRoot it
// also creates an ML-DSA-87 signing key certified by pqRoot, and the
// endorsement of pqRoot by root. A tenant that has an ML-DSA-87 root must
// keep using it: devices that pinned it reject anything signed without.
func IssueSigningKey(root ed25519.PrivateKey, pqRoot *mldsa.PrivateKey, tenantID, serverDir string, validFor time.Duration) (*signing.Cert, error) {
	if pqRoot == nil {
		if _, err := os.Stat(filepath.Join(serverDir, EndorsementFile)); err == nil {
			return nil, errors.New("this tenant has an ML-DSA-87 root (" + EndorsementFile + "); pass root-pq.key too, or devices that pinned it will reject the new key")
		}
	}
	sk, err := signing.GenerateKey()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert, err := signing.IssueCert(root, tenantID, sk.Public().(ed25519.PublicKey), now.Add(-5*time.Minute), now.Add(validFor))
	if err != nil {
		return nil, err
	}
	var pqKey *mldsa.PrivateKey
	var end *signing.RootEndorsement
	if pqRoot != nil {
		if pqKey, err = signing.GeneratePQKey(); err != nil {
			return nil, err
		}
		if err := cert.CertifyPQ(pqRoot, pqKey.PublicKey()); err != nil {
			return nil, err
		}
		if end, err = signing.Endorse(root, pqRoot, tenantID); err != nil {
			return nil, err
		}
	}
	if err := signing.WriteKey(filepath.Join(serverDir, SigningKeyFile), "signing", sk); err != nil {
		return nil, err
	}
	if pqKey != nil {
		if err := signing.WritePQKey(filepath.Join(serverDir, PQSigningKeyFile), "signing", pqKey); err != nil {
			return nil, err
		}
		if err := signing.WriteJSON(filepath.Join(serverDir, EndorsementFile), end, 0o644); err != nil {
			return nil, err
		}
	}
	if err := signing.WriteJSON(filepath.Join(serverDir, CertFile), cert, 0o644); err != nil {
		return nil, err
	}
	rootPub := root.Public().(ed25519.PublicKey)
	if err := signing.WriteJSON(filepath.Join(serverDir, RootPublicFile), RootPublic{TenantID: tenantID, KeyID: signing.KeyID(rootPub), PublicKey: rootPub}, 0o644); err != nil {
		return nil, err
	}
	return cert, nil
}

// ReadPQRootBeside reads root-pq.key from the directory of rootPath, or
// returns nil if there is none.
func ReadPQRootBeside(rootPath string) (*mldsa.PrivateKey, error) {
	p := filepath.Join(filepath.Dir(rootPath), PQRootKeyFile)
	k, err := signing.ReadPQKey(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return k, err
}
