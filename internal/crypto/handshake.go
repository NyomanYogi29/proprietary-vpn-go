package crypto

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/hkdf"
)

const (
	X25519KeySize          = 32
	DefaultRotationPeriod  = 2 * time.Minute
	defaultHandshakeDomain = "proprietary-vpn-go-v1"
)

var ErrInvalidPublicKey = errors.New("invalid X25519 public key")

// KeyPair holds an ephemeral X25519 key pair used for session key agreement.
type KeyPair struct {
	Private *ecdh.PrivateKey
	Public  [X25519KeySize]byte
}

// GenerateKeyPair creates a fresh X25519 ECDH key pair.
func GenerateKeyPair() (*KeyPair, error) {
	priv, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate X25519 keypair: %w", err)
	}

	var pub [X25519KeySize]byte
	copy(pub[:], priv.PublicKey().Bytes())
	return &KeyPair{
		Private: priv,
		Public:  pub,
	}, nil
}

// ComputeSharedSecret computes the raw X25519 ECDH shared secret with a peer's public key.
func ComputeSharedSecret(priv *ecdh.PrivateKey, peerPub [X25519KeySize]byte) ([]byte, error) {
	if priv == nil {
		return nil, errors.New("private key is required")
	}

	remote, err := ecdh.X25519().NewPublicKey(peerPub[:])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPublicKey, err)
	}

	secret, err := priv.ECDH(remote)
	if err != nil {
		return nil, fmt.Errorf("compute X25519 shared secret: %w", err)
	}
	return secret, nil
}

// DeriveSessionKeys expands a shared secret into two 32-byte keys (initiator->responder,
// responder->initiator) using HKDF-SHA256.
func DeriveSessionKeys(sharedSecret, salt []byte, info string) (initToResp, respToInit []byte, err error) {
	if len(sharedSecret) == 0 {
		return nil, nil, errors.New("shared secret is required")
	}
	if info == "" {
		info = defaultHandshakeDomain
	}

	reader := hkdf.New(sha256.New, sharedSecret, salt, []byte(info))
	buf := make([]byte, KeySize*2)
	if _, err := io.ReadFull(reader, buf); err != nil {
		return nil, nil, fmt.Errorf("hkdf expand: %w", err)
	}
	return buf[:KeySize], buf[KeySize:], nil
}

// SessionKeys holds the directional AEAD keys established by a handshake.
type SessionKeys struct {
	TxKey []byte
	RxKey []byte
}

// FinalizeInitiator derives (txKey, rxKey) from the client's perspective.
func FinalizeInitiator(client *KeyPair, serverPub [X25519KeySize]byte, salt []byte) (SessionKeys, error) {
	secret, err := ComputeSharedSecret(client.Private, serverPub)
	if err != nil {
		return SessionKeys{}, err
	}
	c2s, s2c, err := DeriveSessionKeys(secret, salt, defaultHandshakeDomain)
	if err != nil {
		return SessionKeys{}, err
	}
	return SessionKeys{TxKey: c2s, RxKey: s2c}, nil
}

// FinalizeResponder derives (txKey, rxKey) from the server's perspective.
func FinalizeResponder(server *KeyPair, clientPub [X25519KeySize]byte, salt []byte) (SessionKeys, error) {
	secret, err := ComputeSharedSecret(server.Private, clientPub)
	if err != nil {
		return SessionKeys{}, err
	}
	c2s, s2c, err := DeriveSessionKeys(secret, salt, defaultHandshakeDomain)
	if err != nil {
		return SessionKeys{}, err
	}
	return SessionKeys{TxKey: s2c, RxKey: c2s}, nil
}

// SessionManager manages active and previous AEAD ciphers for periodic key rotation
// without dropping in-flight packets during a key transition.
type SessionManager struct {
	mu             sync.RWMutex
	current        *Cipher
	previous       *Cipher
	rotatedAt      time.Time
	rotateInterval time.Duration
	generation     uint64
}

func NewSessionManager(initialKey []byte, rotateInterval time.Duration) (*SessionManager, error) {
	c, err := NewCipher(initialKey)
	if err != nil {
		return nil, err
	}
	if rotateInterval <= 0 {
		rotateInterval = DefaultRotationPeriod
	}

	return &SessionManager{
		current:        c,
		rotatedAt:      time.Now(),
		rotateInterval: rotateInterval,
		generation:     1,
	}, nil
}

func (sm *SessionManager) Current() *Cipher {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.current
}

func (sm *SessionManager) Generation() uint64 {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return sm.generation
}

func (sm *SessionManager) NeedsRotation(now time.Time) bool {
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	return now.Sub(sm.rotatedAt) >= sm.rotateInterval
}

// Rotate installs a new cipher derived from newKey and retains the previous cipher
// for decrypting late in-flight packets.
func (sm *SessionManager) Rotate(newKey []byte, now time.Time) error {
	next, err := NewCipher(newKey)
	if err != nil {
		return err
	}

	sm.mu.Lock()
	sm.previous = sm.current
	sm.current = next
	sm.rotatedAt = now
	sm.generation++
	sm.mu.Unlock()
	return nil
}

// DecryptWithFallback attempts decryption with the current cipher first, then the
// previous cipher if one exists.
func (sm *SessionManager) DecryptWithFallback(counter uint64, ciphertext, aad []byte) ([]byte, error) {
	sm.mu.RLock()
	cur := sm.current
	prev := sm.previous
	sm.mu.RUnlock()

	if pt, err := cur.Decrypt(counter, ciphertext, aad); err == nil {
		return pt, nil
	}
	if prev != nil {
		return prev.Decrypt(counter, ciphertext, aad)
	}
	return nil, ErrAuthFailed
}
