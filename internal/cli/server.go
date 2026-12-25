package cli

import (
	"fmt"

	"github.com/NyomanYogi29/proprietary-vpn-go/internal/config"
	"github.com/NyomanYogi29/proprietary-vpn-go/internal/transport"
	"github.com/spf13/cobra"
)

func newServerCmd() *cobra.Command {
	cfg := config.DefaultServerConfig()
	var outIface string

	cmd := &cobra.Command{
		Use:   "server",
		Short: "Run VPN in server mode",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := cfg.Validate(); err != nil {
				return fmt.Errorf("invalid server config: %w", err)
			}

			conn, err := transport.ListenUDP(cfg.ListenAddr)
			if err != nil {
				return err
			}

			fmt.Printf("server starting: listen=%s tun=%s cidr=%s mtu=%d\n",
				cfg.ListenAddr, cfg.TunName, cfg.CIDR, cfg.MTU)
			return runTunnel(cmd.Context(), cfg, conn, 0, outIface)
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "Server UDP listen address (env: VPN_LISTEN)")
	flags.StringVar(&cfg.TunName, "tun", cfg.TunName, "TUN interface name (env: TUN_NAME)")
	flags.StringVar(&cfg.CIDR, "cidr", cfg.CIDR, "Virtual interface IP/CIDR (env: VPN_CIDR)")
	flags.IntVar(&cfg.MTU, "mtu", cfg.MTU, "TUN interface MTU (env: VPN_MTU)")
	flags.StringVar(&cfg.PSK, "psk", cfg.PSK, "Pre-shared key hex, 32 bytes (env: VPN_PSK)")
	flags.StringVar(&outIface, "out-iface", "", "Optional outbound interface for server NAT masquerading")

	return cmd
}
