package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

const (
	MinMTU = 1280
	MaxMTU = 1420

	// Chacha20 64 hex chars (32 bytes)
	PSKByteLen = 32
)

type Config struct {
	Mode       string // Server or client?
	ListenAddr string // For server
	Endpoint   string // For client
	TunName    string // The name of virtual interface
	CIDR       string // Virtual IP & Subnet
	MTU        int    // Max packet size for TUN interface
	PSK        string // Pre-shared key in hex format
}

func DefaultServerConfig() Config {
	return Config{
		Mode:       "server",
		ListenAddr: getEnv("VPN_LISTEN", ":51820"),
		TunName:    getEnv("TUN_NAME", "tun0"),
		CIDR:       getEnv("VPN_CIDR", "10.9.0.1/24"),
		MTU:        int(GetEnvInt("VPN_MTU", 1420)),
		PSK:        getEnv("VPN_PSK", ""),
	}
}

func DefaultClientConfig() Config {
	return Config{
		Mode:     "client",
		Endpoint: getEnv("VPN_ENDPOINT", ""),
		TunName:  getEnv("TUN_NAME", "tun0"),
		CIDR:     getEnv("VPN_CIDR", "10.9.0.1/24"),
		MTU:      int(GetEnvInt("VPN_MTU", 1420)),
		PSK:      getEnv("VPN_PSK", ""),
	}
}

func (c Config) Validate() error {
	switch c.Mode {
	case "server":
		if c.ListenAddr == "" {
			return errors.New("Listen address is required in server mode")
		}
		if err := validateHostPort(c.ListenAddr); err != nil {
			return fmt.Errorf("Invalid listen address %q: %w", c.ListenAddr, err)
		}
	case "client":
		if c.Endpoint == "" {
			return errors.New("endpoint is required in client mode")
		}
		if err := validateHostPort(c.Endpoint); err != nil {
			return fmt.Errorf("invalid endpoint %q: %w", c.Endpoint, err)
		}

	default:
		return fmt.Errorf("invalid mode %q: must be \"server\" or \"client\"", c.Mode)
	}

	if strings.TrimSpace(c.TunName) == "" {
		return errors.New("tun interface name is required")
	}

	if _, err := netip.ParsePrefix(c.CIDR); err != nil {
		return fmt.Errorf("invalid cidr %q: %w", c.CIDR, err)
	}

	if c.MTU < MinMTU || c.MTU > MaxMTU {
		return fmt.Errorf("invalid mtu %d: must be between %d and %d", c.MTU, MinMTU, MaxMTU)
	}

	// If PSK is presence, make sure it's 32 bytes long
	if c.PSK != "" {
		key, err := hex.DecodeString(c.PSK)
		if err != nil {
			return fmt.Errorf("invalid psk: must be valid hex: %w", err)
		}

		if len(key) != PSKByteLen {
			return fmt.Errorf("invalid psk length: got %d bytes, want %d bytes", len(key), PSKByteLen)
		}
	}

	return nil
}

func validateHostPort(addr string) error {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}

	port, err := strconv.Atoi(portStr)
	if err != nil {
		return fmt.Errorf("port %q is not a number", portStr)
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d out of range (1-65535)", port)
	}

	return nil
}

func getEnv(key string, fallback string) string {
	if value, exists := os.LookupEnv(key); exists {
		return value
	}
	return fallback
}

func GetEnvInt(key string, fallback int) int {
	value, ok := os.LookupEnv(key)
	if !ok || strings.TrimSpace(value) == "" {
		return fallback
	}

	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return fallback
	}

	return parsed
}
