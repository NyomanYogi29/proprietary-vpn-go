package transport

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/NyomanYogi29/proprietary-vpn-go/internal/crypto"
	"github.com/NyomanYogi29/proprietary-vpn-go/internal/protocol"
)

func TestEncryptKeepaliveFrameRoundtrip(t *testing.T) {
	key := make([]byte, crypto.KeySize)
	for i := range key {
		key[i] = 0x5A
	}
	c, err := crypto.NewCipher(key)
	if err != nil {
		t.Fatalf("NewCipher() error: %v", err)
	}

	frame, err := EncryptKeepaliveFrame(c, 7, 99)
	if err != nil {
		t.Fatalf("EncryptKeepaliveFrame() error: %v", err)
	}

	hdr, ct, err := protocol.DecodePacket(frame)
	if err != nil {
		t.Fatalf("DecodePacket() error: %v", err)
	}
	if hdr.Type != protocol.PacketTypeKeepalive || hdr.PeerID != 7 || hdr.Counter != 99 {
		t.Fatalf("unexpected header: %+v", hdr)
	}

	pt, err := c.Decrypt(hdr.Counter, ct, frame[:protocol.HeaderSize])
	if err != nil {
		t.Fatalf("Decrypt() error: %v", err)
	}
	if len(pt) != 0 {
		t.Fatalf("expected empty keepalive payload, got %d bytes", len(pt))
	}
}

func TestKeepaliveLoopSendsOnTicker(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var count atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		KeepaliveLoop(ctx, 10*time.Millisecond, func() error {
			if count.Add(1) >= 3 {
				cancel()
			}
			return nil
		})
	}()

	select {
	case <-done:
	case <-time.After(1 * time.Second):
		t.Fatalf("KeepaliveLoop did not trigger enough ticks in time")
	}

	if got := count.Load(); got < 3 {
		t.Fatalf("sent %d keepalives, want >= 3", got)
	}
}

func TestCleanupStalePeersLoop(t *testing.T) {
	table := NewPeerTable()
	now := time.Now()

	table.Upsert(Peer{
		ID:        1,
		VirtualIP: netip.MustParseAddr("10.9.0.2"),
		Endpoint:  &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 50001},
		LastSeen:  now.Add(-2 * time.Second), // stale
	})
	table.Upsert(Peer{
		ID:        2,
		VirtualIP: netip.MustParseAddr("10.9.0.3"),
		Endpoint:  &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 50002},
		LastSeen:  now.Add(10 * time.Second), // active
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	removedCh := make(chan Peer, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		CleanupStalePeersLoop(ctx, table, 10*time.Millisecond, 500*time.Millisecond, func(p Peer) {
			removedCh <- p
			cancel()
		})
	}()

	select {
	case removed := <-removedCh:
		if removed.ID != 1 {
			t.Fatalf("removed peer ID = %d, want 1", removed.ID)
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("stale peer was not removed in time")
	}
	<-done

	if _, ok := table.GetByID(1); ok {
		t.Fatalf("expected stale peer 1 to be removed")
	}
	if _, ok := table.GetByID(2); !ok {
		t.Fatalf("expected active peer 2 to remain")
	}
}
