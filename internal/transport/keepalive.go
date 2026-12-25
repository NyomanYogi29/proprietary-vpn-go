package transport

import (
	"context"
	"time"

	"github.com/NyomanYogi29/proprietary-vpn-go/internal/crypto"
	"github.com/NyomanYogi29/proprietary-vpn-go/internal/protocol"
)

const (
	DefaultKeepaliveInterval = 15 * time.Second
	DefaultPeerTimeout       = 45 * time.Second
)

// EncryptKeepaliveFrame builds an authenticated, empty-payload keepalive frame.
func EncryptKeepaliveFrame(c *crypto.Cipher, peerID uint32, counter uint64) ([]byte, error) {
	hdr := protocol.Header{
		Type:    protocol.PacketTypeKeepalive,
		PeerID:  peerID,
		Counter: counter,
	}

	aad, err := protocol.EncodeHeader(hdr)
	if err != nil {
		return nil, err
	}

	ciphertext := c.Encrypt(hdr.Counter, nil, aad)
	return protocol.EncodePacket(hdr, ciphertext)
}

// KeepaliveLoop calls send on every interval tick until ctx is cancelled.
func KeepaliveLoop(ctx context.Context, interval time.Duration, send func() error) {
	if interval <= 0 || send == nil {
		return
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = send()
		}
	}
}

// CleanupStalePeersLoop periodically removes peers whose LastSeen timestamp
// exceeds timeout and invokes onRemove (if non-nil) for each removed peer.
func CleanupStalePeersLoop(ctx context.Context, table *PeerTable, interval, timeout time.Duration, onRemove func(Peer)) {
	if table == nil || interval <= 0 || timeout <= 0 {
		return
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			removed := table.RemoveStale(timeout, now)
			if onRemove != nil {
				for _, p := range removed {
					onRemove(p)
				}
			}
		}
	}
}
