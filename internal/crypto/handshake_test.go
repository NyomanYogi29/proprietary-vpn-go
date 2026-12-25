package crypto

import (
	"bytes"
	"testing"
	"time"
)

func TestClientServerHandshakeFlow(t *testing.T) {
	clientKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(client) error: %v", err)
	}
	serverKP, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair(server) error: %v", err)
	}

	salt := []byte("session-salt-123456")

	clientKeys, err := FinalizeInitiator(clientKP, serverKP.Public, salt)
	if err != nil {
		t.Fatalf("FinalizeInitiator() error: %v", err)
	}
	serverKeys, err := FinalizeResponder(serverKP, clientKP.Public, salt)
	if err != nil {
		t.Fatalf("FinalizeResponder() error: %v", err)
	}

	if !bytes.Equal(clientKeys.TxKey, serverKeys.RxKey) {
		t.Fatalf("client TxKey does not match server RxKey")
	}
	if !bytes.Equal(clientKeys.RxKey, serverKeys.TxKey) {
		t.Fatalf("client RxKey does not match server TxKey")
	}
	if bytes.Equal(clientKeys.TxKey, clientKeys.RxKey) {
		t.Fatalf("directional keys must be distinct")
	}

	// Verify derived keys work end-to-end with ChaCha20-Poly1305.
	clientTx, err := NewCipher(clientKeys.TxKey)
	if err != nil {
		t.Fatalf("NewCipher(clientTx) error: %v", err)
	}
	serverRx, err := NewCipher(serverKeys.RxKey)
	if err != nil {
		t.Fatalf("NewCipher(serverRx) error: %v", err)
	}

	aad := []byte("hdr")
	msg := []byte("post-handshake encrypted payload")
	ct := clientTx.Encrypt(1, msg, aad)
	pt, err := serverRx.Decrypt(1, ct, aad)
	if err != nil {
		t.Fatalf("Decrypt() error: %v", err)
	}
	if !bytes.Equal(pt, msg) {
		t.Fatalf("Decrypt() = %q, want %q", pt, msg)
	}
}

func TestSessionManagerKeyRotation(t *testing.T) {
	t0 := time.Now()
	sm, err := NewSessionManager(testKey(0x11), 30*time.Second)
	if err != nil {
		t.Fatalf("NewSessionManager() error: %v", err)
	}

	if sm.NeedsRotation(t0.Add(10 * time.Second)) {
		t.Fatalf("did not expect rotation before interval")
	}

	// Encrypt a packet with generation 1.
	aad := []byte("hdr")
	oldMsg := []byte("in-flight packet before rotation")
	oldCT := sm.Current().Encrypt(1, oldMsg, aad)

	// Rotate to generation 2.
	if err := sm.Rotate(testKey(0x22), t0.Add(31*time.Second)); err != nil {
		t.Fatalf("Rotate() error: %v", err)
	}
	if sm.Generation() != 2 {
		t.Fatalf("Generation() = %d, want 2", sm.Generation())
	}

	// Packet from previous generation still decrypts during transition.
	gotOld, err := sm.DecryptWithFallback(1, oldCT, aad)
	if err != nil {
		t.Fatalf("DecryptWithFallback(old) error: %v", err)
	}
	if !bytes.Equal(gotOld, oldMsg) {
		t.Fatalf("got %q, want %q", gotOld, oldMsg)
	}

	// Packet encrypted with new generation decrypts directly.
	newMsg := []byte("packet after rotation")
	newCT := sm.Current().Encrypt(2, newMsg, aad)
	gotNew, err := sm.DecryptWithFallback(2, newCT, aad)
	if err != nil {
		t.Fatalf("DecryptWithFallback(new) error: %v", err)
	}
	if !bytes.Equal(gotNew, newMsg) {
		t.Fatalf("got %q, want %q", gotNew, newMsg)
	}
}
