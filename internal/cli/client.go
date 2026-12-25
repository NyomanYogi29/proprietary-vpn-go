package cli

import (
	"fmt"

	"github.com/NyomanYogi29/proprietary-vpn-go/internal/config"
	"github.com/NyomanYogi29/proprietary-vpn-go/internal/transport"
	"github.com/spf13/cobra"
)

func newClientCmd() *cobra.Command {
	cfg := config.DefaultClientConfig()

	cmd := &cobra.Command{
		Use:   "client",
		Short: "Run VPN in client mode",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := cfg.Validate(); err != nil {
				return fmt.Errorf("invalid client config: %w", err)
			}

			conn, err := transport.DialUDP(cfg.Endpoint)
			if err != nil {
				return err
			}

			fmt.Printf("client starting: endpoint=%s tun=%s cidr=%s mtu=%d\n",
				cfg.Endpoint, cfg.TunName, cfg.CIDR, cfg.MTU)
			return runTunnel(cmd.Context(), cfg, conn, 1, "")
		},
	}

	flags := cmd.Flags()
	flags.StringVar(&cfg.Endpoint, "endpoint", cfg.Endpoint, "Server UDP address (env: VPN_ENDPOINT)")
	flags.StringVar(&cfg.TunName, "tun", cfg.TunName, "TUN interface name (env: TUN_NAME)")
	flags.StringVar(&cfg.CIDR, "cidr", cfg.CIDR, "Virtual interface IP/CIDR (env: VPN_CIDR)")
	flags.IntVar(&cfg.MTU, "mtu", cfg.MTU, "TUN interface MTU (env: VPN_MTU)")
	flags.StringVar(&cfg.PSK, "psk", cfg.PSK, "Pre-shared key hex, 32 bytes (env: VPN_PSK)")

	return cmd
}
