package crypto

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	KeySize   = chacha20poly1305.KeySize   // 32 bytes
	NonceSize = chacha20poly1305.NonceSize // 12 bytes
	Overhead  = chacha20poly1305.Overhead  // 16 bytes auth tag
)

var (
	ErrInvalidKeySize = errors.New("invalid key size")
	ErrAuthFailed     = errors.New("decryption authentication failed")
)

type Cipher struct {
	aead cipher.AEAD
}

// NewCipher wraps ChaCha20-Poly1305 initialization from a 32-byte key.
func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, fmt.Errorf("%w: got %d bytes, want %d bytes", ErrInvalidKeySize, len(key), KeySize)
	}

	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}

	return &Cipher{aead: aead}, nil
}

// NonceFromCounter builds a 12-byte nonce from a 64-bit packet counter.
// Bytes [0:4] are zero-padded; bytes [4:12] store the counter in BigEndian.
func NonceFromCounter(counter uint64) [NonceSize]byte {
	var nonce [NonceSize]byte
	binary.BigEndian.PutUint64(nonce[4:12], counter)
	return nonce
}

// Encrypt seals plaintext with ChaCha20-Poly1305 using the counter-derived nonce
// and binds aad (typically the encoded packet header) to the auth tag.
func (c *Cipher) Encrypt(counter uint64, plaintext, aad []byte) []byte {
	nonce := NonceFromCounter(counter)
	return c.aead.Seal(nil, nonce[:], plaintext, aad)
}

// Decrypt authenticates and opens ciphertext using the same counter and aad.
func (c *Cipher) Decrypt(counter uint64, ciphertext, aad []byte) ([]byte, error) {
	nonce := NonceFromCounter(counter)
	plaintext, err := c.aead.Open(nil, nonce[:], ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrAuthFailed, err)
	}
	return plaintext, nil
}
