package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"sync/atomic"

	"github.com/NyomanYogi29/proprietary-vpn-go/internal/crypto"
	"github.com/NyomanYogi29/proprietary-vpn-go/internal/protocol"
	"github.com/NyomanYogi29/proprietary-vpn-go/internal/replay"
	"github.com/NyomanYogi29/proprietary-vpn-go/internal/tun"
)

// PacketDevice abstracts the TUN interface so the tunnel loop can be tested without root.
type PacketDevice interface {
	ReadPacket() ([]byte, error)
	ReleasePacket(buf []byte)
	WritePacket(pkt []byte) (int, error)
	Close() error
}

// TunnelConfig holds the dependencies for a 1-to-1 encrypted UDP tunnel.
type TunnelConfig struct {
	Device PacketDevice
	Conn   *net.UDPConn
	Cipher *crypto.Cipher
	PeerID uint32
}

// Tunnel relays IP packets between a PacketDevice and a UDPConn using AEAD encryption
// and sliding-window anti-replay protection.
type Tunnel struct {
	dev    PacketDevice
	conn   *net.UDPConn
	cipher *crypto.Cipher
	peerID uint32

	txCounter atomic.Uint64
	window    replay.Window // owned exclusively by udpToTUN

	peerMu   sync.RWMutex
	peerAddr *net.UDPAddr // learned on server after first authenticated packet
}

// NewTunnel validates cfg and returns a ready-to-run Tunnel.
func NewTunnel(cfg TunnelConfig) (*Tunnel, error) {
	if cfg.Device == nil {
		return nil, errors.New("tunnel device is required")
	}
	if cfg.Conn == nil {
		return nil, errors.New("tunnel udp connection is required")
	}
	if cfg.Cipher == nil {
		return nil, errors.New("tunnel cipher is required")
	}

	return &Tunnel{
		dev:    cfg.Device,
		conn:   cfg.Conn,
		cipher: cfg.Cipher,
		peerID: cfg.PeerID,
	}, nil
}

// Run starts the bidirectional TUN<->UDP forwarding loops and blocks until ctx is
// cancelled or an unrecoverable I/O error occurs.
func (t *Tunnel) Run(ctx context.Context) error {
	loopCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() {
			_ = t.conn.Close()
			_ = t.dev.Close()
		})
	}
	defer closeAll()

	stopWatch := make(chan struct{})
	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		select {
		case <-loopCtx.Done():
			closeAll()
		case <-stopWatch:
		}
	}()

	errCh := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		if err := t.tunToUDP(loopCtx); err != nil {
			errCh <- err
			cancel()
		}
	}()

	go func() {
		defer wg.Done()
		if err := t.udpToTUN(loopCtx); err != nil {
			errCh <- err
			cancel()
		}
	}()

	wg.Wait()
	close(stopWatch)
	watchWG.Wait()
	close(errCh)

	if ctx.Err() != nil {
		return nil
	}
	if err, ok := <-errCh; ok {
		return err
	}
	return nil
}

func (t *Tunnel) tunToUDP(ctx context.Context) error {
	for {
		pkt, err := t.dev.ReadPacket()
		if err != nil {
			if ctx.Err() != nil || isClosedErr(err) {
				return nil
			}
			return fmt.Errorf("read tun: %w", err)
		}

		frame, err := t.encryptDataFrame(pkt)
		t.dev.ReleasePacket(pkt)
		if err != nil {
			return fmt.Errorf("encrypt packet: %w", err)
		}

		if err := t.sendFrame(frame); err != nil {
			if ctx.Err() != nil || isClosedErr(err) {
				return nil
			}
			return fmt.Errorf("send udp: %w", err)
		}
	}
}

func (t *Tunnel) udpToTUN(ctx context.Context) error {
	buf := make([]byte, tun.DefaultBufferSize)
	connected := t.conn.RemoteAddr() != nil

	for {
		var (
			n    int
			addr *net.UDPAddr
			err  error
		)
		if connected {
			n, err = t.conn.Read(buf)
		} else {
			n, addr, err = t.conn.ReadFromUDP(buf)
		}
		if err != nil {
			if ctx.Err() != nil || isClosedErr(err) {
				return nil
			}
			return fmt.Errorf("read udp: %w", err)
		}

		plaintext, ok := t.decryptDataFrame(buf[:n])
		if !ok {
			continue
		}

		// Only update the server's peer address after decryption succeeds so
		// unauthenticated packets cannot redirect outbound tunnel traffic.
		if !connected && addr != nil {
			t.setPeerAddr(addr)
		}

		if _, err := t.dev.WritePacket(plaintext); err != nil {
			if ctx.Err() != nil || isClosedErr(err) {
				return nil
			}
			return fmt.Errorf("write tun: %w", err)
		}
	}
}

func (t *Tunnel) encryptDataFrame(plaintext []byte) ([]byte, error) {
	hdr := protocol.Header{
		Type:    protocol.PacketTypeData,
		PeerID:  t.peerID,
		Counter: t.txCounter.Add(1),
	}

	aad, err := protocol.EncodeHeader(hdr)
	if err != nil {
		return nil, err
	}

	ciphertext := t.cipher.Encrypt(hdr.Counter, plaintext, aad)
	return protocol.EncodePacket(hdr, ciphertext)
}

func (t *Tunnel) decryptDataFrame(frame []byte) ([]byte, bool) {
	hdr, ciphertext, err := protocol.DecodePacket(frame)
	if err != nil || hdr.Type != protocol.PacketTypeData {
		return nil, false
	}

	aad := frame[:protocol.HeaderSize]
	plaintext, err := t.cipher.Decrypt(hdr.Counter, ciphertext, aad)
	if err != nil {
		return nil, false
	}

	// Authenticate before updating the replay window so forged counters cannot poison it.
	if !t.window.Allow(hdr.Counter) {
		return nil, false
	}

	return plaintext, true
}

func (t *Tunnel) sendFrame(frame []byte) error {
	if t.conn.RemoteAddr() != nil {
		_, err := t.conn.Write(frame)
		return err
	}

	addr := t.getPeerAddr()
	if addr == nil {
		// Server has not received an authenticated packet from a client yet.
		return nil
	}
	_, err := t.conn.WriteToUDP(frame, addr)
	return err
}

func (t *Tunnel) setPeerAddr(addr *net.UDPAddr) {
	t.peerMu.Lock()
	t.peerAddr = addr
	t.peerMu.Unlock()
}

func (t *Tunnel) getPeerAddr() *net.UDPAddr {
	t.peerMu.RLock()
	addr := t.peerAddr
	t.peerMu.RUnlock()
	return addr
}

func isClosedErr(err error) bool {
	return errors.Is(err, net.ErrClosed) || errors.Is(err, os.ErrClosed)
}
