package cli

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/NyomanYogi29/proprietary-vpn-go/internal/config"
	"github.com/NyomanYogi29/proprietary-vpn-go/internal/crypto"
	"github.com/NyomanYogi29/proprietary-vpn-go/internal/transport"
	"github.com/NyomanYogi29/proprietary-vpn-go/internal/tun"
)

func runTunnel(parentCtx context.Context, cfg config.Config, conn *net.UDPConn, peerID uint32, outIface string) error {
	if cfg.PSK == "" {
		_ = conn.Close()
		return errors.New("psk is required to start the tunnel (use --psk or VPN_PSK)")
	}

	key, err := hex.DecodeString(cfg.PSK)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("decode psk: %w", err)
	}

	cipher, err := crypto.NewCipher(key)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("init cipher: %w", err)
	}

	dev, err := tun.Open(cfg.TunName, tun.DefaultBufferSize)
	if err != nil {
		_ = conn.Close()
		return err
	}

	if err := tun.ConfigureInterface(dev.Name(), cfg.CIDR, cfg.MTU); err != nil {
		_ = dev.Close()
		_ = conn.Close()
		return fmt.Errorf("configure tun %q: %w", dev.Name(), err)
	}

	if outIface != "" {
		if err := tun.EnableServerNAT(cfg.CIDR, outIface); err != nil {
			_ = dev.Close()
			_ = conn.Close()
			return fmt.Errorf("enable server nat on %q: %w", outIface, err)
		}
	}

	tunnel, err := transport.NewTunnel(transport.TunnelConfig{
		Device: dev,
		Conn:   conn,
		Cipher: cipher,
		PeerID: peerID,
	})
	if err != nil {
		_ = dev.Close()
		_ = conn.Close()
		return err
	}

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, stop := signal.NotifyContext(parentCtx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	return tunnel.Run(ctx)
}
