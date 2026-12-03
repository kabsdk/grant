// Package passwordkey encrypts the passwords Grant keeps for service accounts.
//
// One random 32-byte key, kept outside the database, encrypts every
// password with AES-256-GCM. Each encryption uses a fresh random nonce and is
// bound to associated data naming the row and user, so a ciphertext copied to
// another row fails to decrypt.
package passwordkey

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// Size is the key length in bytes.
const Size = 32

// Key is a loaded encryption key. Its bytes never leave the package.
type Key struct {
	id   string
	aead cipher.AEAD
}

// New returns a key for raw, which must be Size random bytes.
func New(raw []byte) (*Key, error) {
	if len(raw) != Size {
		return nil, fmt.Errorf("the service-account encryption key must be %d bytes, not %d", Size, len(raw))
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	// The ID names the key without revealing it, so a row encrypted with
	// another key is reported as such rather than as damaged.
	digest := sha256.Sum256(append([]byte("grant-service-password-key-id:"), raw...))
	return &Key{id: hex.EncodeToString(digest[:8]), aead: aead}, nil
}

// Parse reads a key: Size random bytes in base64, for example the output of
// `openssl rand -base64 32`. Errors never include the key.
func Parse(text string) (*Key, error) {
	text = strings.TrimSpace(text)
	for _, encoding := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if raw, err := encoding.DecodeString(text); err == nil {
			if len(raw) != Size {
				return nil, fmt.Errorf("service_account_encryption_key must be %d bytes, not %d; make one with `openssl rand -base64 32`", Size, len(raw))
			}
			return New(raw)
		}
	}
	return nil, errors.New("service_account_encryption_key is not base64; make one with `openssl rand -base64 32`")
}

// ID identifies the key: 16 hexadecimal digits.
func (k *Key) ID() string { return k.id }

// Seal encrypts plaintext bound to associatedData.
func (k *Key) Seal(plaintext, associatedData []byte) (nonce, ciphertext []byte, err error) {
	nonce = make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, fmt.Errorf("make a nonce: %w", err)
	}
	return nonce, k.aead.Seal(nil, nonce, plaintext, associatedData), nil
}

// ErrDamaged means a ciphertext, its nonce, or its associated data was changed,
// or another key encrypted it.
var ErrDamaged = errors.New("the kept password can't be decrypted: it was changed, or another key encrypted it")

// Open decrypts what Seal returned for the same associatedData.
func (k *Key) Open(nonce, ciphertext, associatedData []byte) ([]byte, error) {
	if len(nonce) != k.aead.NonceSize() {
		return nil, ErrDamaged
	}
	plaintext, err := k.aead.Open(nil, nonce, ciphertext, associatedData)
	if err != nil {
		return nil, ErrDamaged
	}
	return plaintext, nil
}
