package control

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// Sealer encrypts tenant secrets with the control plane's master key
// (XChaCha20-Poly1305). The tenant slug is bound in as associated data, so
// one tenant's secrets can't be swapped into another's record.
type Sealer struct {
	key []byte
}

// NewSealer takes a 32-byte master key, base64 encoded (as in
// MDM_CONTROL_MASTER_KEY; `openssl rand -base64 32` makes one).
func NewSealer(b64 string) (*Sealer, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(key) != chacha20poly1305.KeySize {
		return nil, errors.New("the master key must be 32 random bytes, base64 encoded (openssl rand -base64 32)")
	}
	return &Sealer{key: key}, nil
}

// Seal encrypts the secrets of tenant slug.
func (s *Sealer) Seal(slug string, sec *Secrets) ([]byte, error) {
	plain, err := json.Marshal(sec)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(s.key)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(plain)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plain, []byte("tenant:"+slug)), nil
}

// Open decrypts the secrets of tenant slug.
func (s *Sealer) Open(slug string, sealed []byte) (*Secrets, error) {
	aead, err := chacha20poly1305.NewX(s.key)
	if err != nil {
		return nil, err
	}
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("sealed secrets are too short")
	}
	plain, err := aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], []byte("tenant:"+slug))
	if err != nil {
		return nil, fmt.Errorf("tenant %s: can't decrypt its secrets (wrong master key?)", slug)
	}
	var sec Secrets
	if err := json.Unmarshal(plain, &sec); err != nil {
		return nil, err
	}
	return &sec, nil
}

// randomHex returns n random bytes, hex encoded. Hex keeps generated
// secrets safe in URLs, .env files and shell here-documents.
func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}
