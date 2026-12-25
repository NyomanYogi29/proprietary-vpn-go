package crypto

import (
	"bytes"
	"errors"
	"testing"

	"github.com/NyomanYogi29/proprietary-vpn-go/internal/protocol"
)

func testKey(fill byte) []byte {
	key := make([]byte, KeySize)
	for i := range key {
		key[i] = fill
	}
	return key
}

func TestNewCipher(t *testing.T) {
	if _, err := NewCipher(testKey(0x42)); err != nil {
		t.Fatalf("NewCipher() unexpected error: %v", err)
	}

	tests := []struct {
		name string
		key  []byte
	}{
		{name: "empty key", key: nil},
		{name: "too short", key: make([]byte, KeySize-1)},
		{name: "too long", key: make([]byte, KeySize+1)},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewCipher(tc.key)
			if !errors.Is(err, ErrInvalidKeySize) {
				t.Fatalf("NewCipher() error = %v, want %v", err, ErrInvalidKeySize)
			}
		})
	}
}

func TestNonceFromCounter(t *testing.T) {
	n0 := NonceFromCounter(0)
	n1 := NonceFromCounter(1)
	if n0 == n1 {
		t.Fatalf("expected unique nonces for different counters")
	}

	want := [NonceSize]byte{0, 0, 0, 0, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	got := NonceFromCounter(0x0102030405060708)
	if got != want {
		t.Fatalf("NonceFromCounter() = %x, want %x", got, want)
	}
}

func TestEncryptDecryptRoundtrip(t *testing.T) {
	c, err := NewCipher(testKey(0xAB))
	if err != nil {
		t.Fatalf("NewCipher() unexpected error: %v", err)
	}

	header := protocol.Header{
		Type:    protocol.PacketTypeData,
		PeerID:  7,
		Counter: 42,
	}
	aad, err := protocol.EncodeHeader(header)
	if err != nil {
		t.Fatalf("EncodeHeader() unexpected error: %v", err)
	}

	plaintext := []byte("secret ip packet payload")
	ciphertext := c.Encrypt(header.Counter, plaintext, aad)
	if len(ciphertext) != len(plaintext)+Overhead {
		t.Fatalf("ciphertext len = %d, want %d", len(ciphertext), len(plaintext)+Overhead)
	}
	if bytes.Equal(ciphertext, plaintext) {
		t.Fatalf("ciphertext must differ from plaintext")
	}

	got, err := c.Decrypt(header.Counter, ciphertext, aad)
	if err != nil {
		t.Fatalf("Decrypt() unexpected error: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("Decrypt() = %q, want %q", got, plaintext)
	}
}

func TestDecryptRejectsTampering(t *testing.T) {
	c, err := NewCipher(testKey(0xCD))
	if err != nil {
		t.Fatalf("NewCipher() unexpected error: %v", err)
	}

	header := protocol.Header{
		Type:    protocol.PacketTypeData,
		PeerID:  1,
		Counter: 10,
	}
	aad, err := protocol.EncodeHeader(header)
	if err != nil {
		t.Fatalf("EncodeHeader() unexpected error: %v", err)
	}

	ciphertext := c.Encrypt(header.Counter, []byte("hello tunnel"), aad)

	tests := []struct {
		name    string
		counter uint64
		ct      []byte
		aad     []byte
	}{
		{
			name:    "tampered auth tag",
			counter: header.Counter,
			ct: func() []byte {
				cp := bytes.Clone(ciphertext)
				cp[len(cp)-1] ^= 0xFF
				return cp
			}(),
			aad: aad,
		},
		{
			name:    "tampered ciphertext byte",
			counter: header.Counter,
			ct: func() []byte {
				cp := bytes.Clone(ciphertext)
				cp[0] ^= 0x01
				return cp
			}(),
			aad: aad,
		},
		{
			name:    "tampered header aad",
			counter: header.Counter,
			ct:      ciphertext,
			aad: func() []byte {
				cp := bytes.Clone(aad)
				cp[0] = protocol.PacketTypeKeepalive
				return cp
			}(),
		},
		{
			name:    "wrong counter nonce",
			counter: header.Counter + 1,
			ct:      ciphertext,
			aad:     aad,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := c.Decrypt(tc.counter, tc.ct, tc.aad)
			if !errors.Is(err, ErrAuthFailed) {
				t.Fatalf("Decrypt() error = %v, want %v", err, ErrAuthFailed)
			}
		})
	}
}
