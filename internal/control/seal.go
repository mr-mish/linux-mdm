package control

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/chacha20poly1305"
)

// Sealer encrypts tenant secrets with the control plane's master key,
// using AES-256-GCM (CNSA 2.0; FIPS 140-3 approved with random nonces).
// The tenant slug is bound in as associated data, so one tenant's secrets
// can't be swapped into another's record.
//
// Secrets sealed before 0.15.0 used XChaCha20-Poly1305; Open still reads
// them and Recover re-seals them with AES-256-GCM.
type Sealer struct {
	key []byte
}

// sealedV2 starts every AES-256-GCM sealed value. A legacy value starts
// with a random XChaCha nonce, so Open falls back to XChaCha when the AES
// tag does not verify.
var sealedV2 = []byte{0x02, 'A', 'G'}

// NewSealer takes a 32-byte master key, base64 encoded (as in
// MDM_CONTROL_MASTER_KEY; `openssl rand -base64 32` makes one).
func NewSealer(b64 string) (*Sealer, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(key) != 32 {
		return nil, errors.New("the master key must be 32 random bytes, base64 encoded (openssl rand -base64 32)")
	}
	return &Sealer{key: key}, nil
}

func (s *Sealer) gcm() (cipher.AEAD, error) {
	block, err := aes.NewCipher(s.key)
	if err != nil {
		return nil, err
	}
	// The nonce is random and prepended to the ciphertext.
	return cipher.NewGCMWithRandomNonce(block)
}

func aad(slug string) []byte { return []byte("tenant:" + slug) }

// Seal encrypts the secrets of tenant slug.
func (s *Sealer) Seal(slug string, sec *Secrets) ([]byte, error) {
	plain, err := json.Marshal(sec)
	if err != nil {
		return nil, err
	}
	aead, err := s.gcm()
	if err != nil {
		return nil, err
	}
	out := append([]byte{}, sealedV2...)
	return aead.Seal(out, nil, plain, aad(slug)), nil
}

// Open decrypts the secrets of tenant slug.
func (s *Sealer) Open(slug string, sealed []byte) (*Secrets, error) {
	sec, _, err := s.open(slug, sealed)
	return sec, err
}

// open also reports whether sealed is in the legacy XChaCha format.
func (s *Sealer) open(slug string, sealed []byte) (*Secrets, bool, error) {
	var plain []byte
	legacy := false
	if bytes.HasPrefix(sealed, sealedV2) {
		aead, err := s.gcm()
		if err != nil {
			return nil, false, err
		}
		plain, _ = aead.Open(nil, nil, sealed[len(sealedV2):], aad(slug))
	}
	if plain == nil {
		aead, err := chacha20poly1305.NewX(s.key)
		if err != nil {
			return nil, false, err
		}
		if len(sealed) >= aead.NonceSize() {
			plain, _ = aead.Open(nil, sealed[:aead.NonceSize()], sealed[aead.NonceSize():], aad(slug))
		}
		legacy = plain != nil
	}
	if plain == nil {
		return nil, false, fmt.Errorf("tenant %s: can't decrypt its secrets (wrong master key?)", slug)
	}
	var sec Secrets
	if err := json.Unmarshal(plain, &sec); err != nil {
		return nil, false, err
	}
	return &sec, legacy, nil
}

// Legacy reports whether sealed uses the pre-0.15.0 XChaCha20-Poly1305
// format.
func (s *Sealer) Legacy(slug string, sealed []byte) bool {
	_, legacy, err := s.open(slug, sealed)
	return err == nil && legacy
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
