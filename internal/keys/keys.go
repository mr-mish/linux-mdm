// Package keys lays out the signing-key files produced by `mdmctl keys`
// and read by the server.
//
//	<dir>/root/root.key           offline root private key (keep off the server)
//	<dir>/server/signing.key      online signing private key
//	<dir>/server/signing.cert.json root-issued certificate for the signing key
//	<dir>/server/root.pub.json    root public key, handed to devices
package keys

import (
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"time"

	"github.com/mr-mish/linux-mdm/internal/signing"
)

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

// LoadServer reads the server key directory.
func LoadServer(dir string) (*ServerKeys, error) {
	key, err := signing.ReadKey(filepath.Join(dir, "signing.key"))
	if err != nil {
		return nil, fmt.Errorf("signing key: %w", err)
	}
	var cert signing.Cert
	if err := signing.ReadJSON(filepath.Join(dir, "signing.cert.json"), &cert); err != nil {
		return nil, fmt.Errorf("signing cert: %w", err)
	}
	var root RootPublic
	if err := signing.ReadJSON(filepath.Join(dir, "root.pub.json"), &root); err != nil {
		return nil, fmt.Errorf("root public key: %w", err)
	}
	if !cert.PublicKey.Equal(key.Public()) {
		return nil, fmt.Errorf("signing.cert.json does not match signing.key")
	}
	return &ServerKeys{Signer: &signing.Signer{Key: key, Cert: &cert}, Root: root}, nil
}

// IssueSigningKey creates a new signing key certified by root and writes
// it into serverDir, replacing any previous signing key.
func IssueSigningKey(root ed25519.PrivateKey, tenantID, serverDir string, validFor time.Duration) (*signing.Cert, error) {
	sk, err := signing.GenerateKey()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	cert, err := signing.IssueCert(root, tenantID, sk.Public().(ed25519.PublicKey), now.Add(-5*time.Minute), now.Add(validFor))
	if err != nil {
		return nil, err
	}
	if err := signing.WriteKey(filepath.Join(serverDir, "signing.key"), "signing", sk); err != nil {
		return nil, err
	}
	if err := signing.WriteJSON(filepath.Join(serverDir, "signing.cert.json"), cert, 0o644); err != nil {
		return nil, err
	}
	rootPub := root.Public().(ed25519.PublicKey)
	if err := signing.WriteJSON(filepath.Join(serverDir, "root.pub.json"), RootPublic{TenantID: tenantID, KeyID: signing.KeyID(rootPub), PublicKey: rootPub}, 0o644); err != nil {
		return nil, err
	}
	return cert, nil
}
