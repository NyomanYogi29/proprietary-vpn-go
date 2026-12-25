package config

import (
	"errors"
	"flag"
	"fmt"
	"net"
	"net/netip"
)

type CLIConfig struct {
	Mode       string
	ListenAddr string
	Endpoint   string
	TunName    string
	CIDR       string
	MTU        int
	PSK        string
}

func (c CLIConfig) Validate() error {
	switch c.Mode {
	case "server":
		if c.ListenAddr == "" {
			return errors.New("listen address is required in server mode")
		}
		if _, _, err := net.SplitHostPort(c.ListenAddr); err != nil {
			return fmt.Errorf("invalid endpoint %q: %w", c.Endpoint, err)
		}
	default:
		return fmt.Errorf("invalid mode %q: must be \"server\" or \"client\"", c.Mode)
	}

	if _, err := netip.ParsePrefix(c.CIDR); err != nil {
		return fmt.Errorf("invalid cidr %q: %w", c.CIDR, err)
	}

	return nil
}

func Parse(args []string) (CLIConfig, error) {
	fs := flag.NewFlagSet("vpn", flag.ContinueOnError)

	var cfg CLIConfig
	fs.StringVar(&cfg.Mode, "mode", "", "Mode: server or client?")
	fs.StringVar(&cfg.ListenAddr, "listen", ":51820", "Server UDP listen address")
	fs.StringVar(&cfg.Endpoint, "endpoint", "", "Client target server address")
	fs.StringVar(&cfg.TunName, "tun", "tun0", "TUN interface name")
	fs.StringVar(&cfg.CIDR, "cidr", "10.9.0.1/24", "Virtual interface IP/CIDR")
	fs.IntVar(&cfg.MTU, "mtu", 1420, "TUN interface MTU")
	fs.StringVar(&cfg.PSK, "psk", "", "Pre-shared key (hex, 32 bytes)")

	if err := fs.Parse(args); err != nil {
		return CLIConfig{}, err
	}

	if err := cfg.Validate(); err != nil {
		return CLIConfig{}, err
	}

	return cfg, nil
}
