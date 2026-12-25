package config

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	validPSK := strings.Repeat("aa", PSKByteLen) // 64 char hex = 32 byte

	tests := []struct {
		name    string
		cfg     Config
		wantErr bool
	}{
		{
			name: "valid server config",
			cfg: Config{
				Mode:       "server",
				ListenAddr: ":51820",
				TunName:    "tun0",
				CIDR:       "10.9.0.1/24",
				MTU:        1420,
				PSK:        validPSK,
			},
			wantErr: false,
		},
		{
			name: "valid client config without psk",
			cfg: Config{
				Mode:     "client",
				Endpoint: "203.0.113.10:51820",
				TunName:  "tun0",
				CIDR:     "10.9.0.2/24",
				MTU:      1280,
			},
			wantErr: false,
		},
		{
			name: "invalid mode",
			cfg: Config{
				Mode:    "proxy",
				TunName: "tun0",
				CIDR:    "10.9.0.1/24",
				MTU:     1420,
			},
			wantErr: true,
		},
		{
			name: "missing server listen address",
			cfg: Config{
				Mode:    "server",
				TunName: "tun0",
				CIDR:    "10.9.0.1/24",
				MTU:     1420,
			},
			wantErr: true,
		},
		{
			name: "port out of range",
			cfg: Config{
				Mode:       "server",
				ListenAddr: ":70000",
				TunName:    "tun0",
				CIDR:       "10.9.0.1/24",
				MTU:        1420,
			},
			wantErr: true,
		},
		{
			name: "missing client endpoint",
			cfg: Config{
				Mode:    "client",
				TunName: "tun0",
				CIDR:    "10.9.0.2/24",
				MTU:     1420,
			},
			wantErr: true,
		},
		{
			name: "invalid cidr",
			cfg: Config{
				Mode:       "server",
				ListenAddr: ":51820",
				TunName:    "tun0",
				CIDR:       "10.9.0.1",
				MTU:        1420,
			},
			wantErr: true,
		},
		{
			name: "mtu too small",
			cfg: Config{
				Mode:       "server",
				ListenAddr: ":51820",
				TunName:    "tun0",
				CIDR:       "10.9.0.1/24",
				MTU:        1000,
			},
			wantErr: true,
		},
		{
			name: "mtu too large",
			cfg: Config{
				Mode:       "server",
				ListenAddr: ":51820",
				TunName:    "tun0",
				CIDR:       "10.9.0.1/24",
				MTU:        1500,
			},
			wantErr: true,
		},
		{
			name: "invalid psk hex",
			cfg: Config{
				Mode:       "server",
				ListenAddr: ":51820",
				TunName:    "tun0",
				CIDR:       "10.9.0.1/24",
				MTU:        1420,
				PSK:        "not-hex",
			},
			wantErr: true,
		},
		{
			name: "wrong psk length",
			cfg: Config{
				Mode:       "server",
				ListenAddr: ":51820",
				TunName:    "tun0",
				CIDR:       "10.9.0.1/24",
				MTU:        1420,
				PSK:        "abcd",
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.Validate()
			if (err != nil) != tc.wantErr {
				t.Fatalf("Validate() error = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestEnvHelpers(t *testing.T) {
	t.Setenv("VPN_LISTEN", "127.0.0.1:9999")
	t.Setenv("VPN_MTU", "1380")

	if got := getEnv("VPN_LISTEN", ":51820"); got != "127.0.0.1:9999" {
		t.Fatalf("getEnv() = %q, want %q", got, "127.0.0.1:9999")
	}
	if got := getEnv("VPN_MISSING", "fallback"); got != "fallback" {
		t.Fatalf("getEnv() missing = %q, want %q", got, "fallback")
	}
	if got := GetEnvInt("VPN_MTU", 1420); got != 1380 {
		t.Fatalf("getEnvInt() = %d, want %d", got, 1380)
	}

	t.Setenv("VPN_MTU", "bukan-angka")
	if got := GetEnvInt("VPN_MTU", 1420); got != 1420 {
		t.Fatalf("getEnvInt() invalid = %d, want fallback %d", got, 1420)
	}
}
