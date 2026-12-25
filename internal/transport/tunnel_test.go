package transport

import (
	"bytes"
	"context"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/NyomanYogi29/proprietary-vpn-go/internal/crypto"
)

type fakeDevice struct {
	readCh  chan []byte
	writeCh chan []byte
	done    chan struct{}
	once    sync.Once
}

func newFakeDevice() *fakeDevice {
	return &fakeDevice{
		readCh:  make(chan []byte, 16),
		writeCh: make(chan []byte, 16),
		done:    make(chan struct{}),
	}
}

func (f *fakeDevice) ReadPacket() ([]byte, error) {
	select {
	case pkt := <-f.readCh:
		cp := make([]byte, len(pkt))
		copy(cp, pkt)
		return cp, nil
	case <-f.done:
		return nil, os.ErrClosed
	}
}

func (f *fakeDevice) ReleasePacket(_ []byte) {}

func (f *fakeDevice) WritePacket(pkt []byte) (int, error) {
	cp := make([]byte, len(pkt))
	copy(cp, pkt)
	select {
	case f.writeCh <- cp:
		return len(cp), nil
	case <-f.done:
		return 0, os.ErrClosed
	}
}

func (f *fakeDevice) Close() error {
	f.once.Do(func() {
		close(f.done)
	})
	return nil
}

func testCipher(t *testing.T, fill byte) *crypto.Cipher {
	t.Helper()
	key := bytes.Repeat([]byte{fill}, crypto.KeySize)
	c, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher failed: %v", err)
	}
	return c
}

func TestTunnelEncryptedUDPLoopback(t *testing.T) {
	serverConn, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}

	clientConn, err := DialUDP(serverConn.LocalAddr().String())
	if err != nil {
		_ = serverConn.Close()
		t.Fatalf("DialUDP failed: %v", err)
	}

	serverDev := newFakeDevice()
	clientDev := newFakeDevice()

	serverTunnel, err := NewTunnel(TunnelConfig{
		Device: serverDev,
		Conn:   serverConn,
		Cipher: testCipher(t, 0xAB),
		PeerID: 0,
	})
	if err != nil {
		t.Fatalf("NewTunnel(server) failed: %v", err)
	}

	clientTunnel, err := NewTunnel(TunnelConfig{
		Device: clientDev,
		Conn:   clientConn,
		Cipher: testCipher(t, 0xAB),
		PeerID: 1,
	})
	if err != nil {
		t.Fatalf("NewTunnel(client) failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	serverErr := make(chan error, 1)
	clientErr := make(chan error, 1)
	go func() { serverErr <- serverTunnel.Run(ctx) }()
	go func() { clientErr <- clientTunnel.Run(ctx) }()

	// Client -> Server
	req := []byte("fake-ipv4-packet-from-client")
	clientDev.readCh <- req

	select {
	case got := <-serverDev.writeCh:
		if !bytes.Equal(got, req) {
			t.Fatalf("server got %q, want %q", got, req)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for packet on server device")
	}

	// Server -> Client (verifies server learned client UDP endpoint after auth)
	resp := []byte("fake-ipv4-reply-from-server")
	serverDev.readCh <- resp

	select {
	case got := <-clientDev.writeCh:
		if !bytes.Equal(got, resp) {
			t.Fatalf("client got %q, want %q", got, resp)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for reply on client device")
	}

	// Graceful shutdown
	cancel()

	for name, ch := range map[string]chan error{"server": serverErr, "client": clientErr} {
		select {
		case err := <-ch:
			if err != nil {
				t.Fatalf("%s returned unexpected error on shutdown: %v", name, err)
			}
		case <-time.After(2 * time.Second):
			t.Fatalf("timed out waiting for %s shutdown", name)
		}
	}
}

func TestDecryptDataFrameRejectsTamperedAndReplayed(t *testing.T) {
	serverConn, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	defer serverConn.Close()

	txTunnel, err := NewTunnel(TunnelConfig{
		Device: newFakeDevice(),
		Conn:   serverConn,
		Cipher: testCipher(t, 0x42),
		PeerID: 7,
	})
	if err != nil {
		t.Fatalf("NewTunnel(tx) failed: %v", err)
	}

	rxTunnel, err := NewTunnel(TunnelConfig{
		Device: newFakeDevice(),
		Conn:   serverConn,
		Cipher: testCipher(t, 0x42),
		PeerID: 0,
	})
	if err != nil {
		t.Fatalf("NewTunnel(rx) failed: %v", err)
	}

	plaintext := []byte("secret-tunnel-payload")
	frame, err := txTunnel.encryptDataFrame(plaintext)
	if err != nil {
		t.Fatalf("encryptDataFrame failed: %v", err)
	}

	// Verify ciphertext does not leak plaintext.
	if bytes.Contains(frame, plaintext) {
		t.Fatal("encrypted frame must not contain raw plaintext")
	}

	// Tampered frame must be rejected and must not consume counter 1.
	tampered := append([]byte(nil), frame...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, ok := rxTunnel.decryptDataFrame(tampered); ok {
		t.Fatal("expected tampered frame to be rejected")
	}

	// Original frame must still be accepted.
	got, ok := rxTunnel.decryptDataFrame(frame)
	if !ok {
		t.Fatal("expected valid frame to be accepted after tampered attempt")
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("got %q, want %q", got, plaintext)
	}

	// Replayed frame must be rejected.
	if _, ok := rxTunnel.decryptDataFrame(frame); ok {
		t.Fatal("expected replayed frame to be rejected")
	}
}

func TestTamperedPacketDoesNotSetServerPeerAddr(t *testing.T) {
	serverConn, err := ListenUDP("127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}

	attackerConn, err := DialUDP(serverConn.LocalAddr().String())
	if err != nil {
		_ = serverConn.Close()
		t.Fatalf("DialUDP failed: %v", err)
	}
	defer attackerConn.Close()

	serverDev := newFakeDevice()
	serverTunnel, err := NewTunnel(TunnelConfig{
		Device: serverDev,
		Conn:   serverConn,
		Cipher: testCipher(t, 0x11),
		PeerID: 0,
	})
	if err != nil {
		t.Fatalf("NewTunnel failed: %v", err)
	}

	attackerTunnel, err := NewTunnel(TunnelConfig{
		Device: newFakeDevice(),
		Conn:   attackerConn,
		Cipher: testCipher(t, 0x99), // wrong key
		PeerID: 9,
	})
	if err != nil {
		t.Fatalf("NewTunnel(attacker) failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- serverTunnel.Run(ctx) }()

	forged, err := attackerTunnel.encryptDataFrame([]byte("spoofed"))
	if err != nil {
		t.Fatalf("encryptDataFrame failed: %v", err)
	}
	if _, err := attackerConn.Write(forged); err != nil {
		t.Fatalf("attacker write failed: %v", err)
	}

	time.Sleep(50 * time.Millisecond)
	if addr := serverTunnel.getPeerAddr(); addr != nil {
		t.Fatalf("expected server peerAddr to remain nil, got %v", addr)
	}

	cancel()
	if err := <-done; err != nil {
		t.Fatalf("server shutdown error: %v", err)
	}
}

func TestNewTunnelValidation(t *testing.T) {
	dev := newFakeDevice()
	cipher := testCipher(t, 0x01)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("ListenUDP failed: %v", err)
	}
	defer conn.Close()

	cases := []struct {
		name string
		cfg  TunnelConfig
	}{
		{name: "missing device", cfg: TunnelConfig{Conn: conn, Cipher: cipher}},
		{name: "missing conn", cfg: TunnelConfig{Device: dev, Cipher: cipher}},
		{name: "missing cipher", cfg: TunnelConfig{Device: dev, Conn: conn}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewTunnel(tc.cfg); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
