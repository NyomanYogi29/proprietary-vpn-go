# proprietary-vpn-go

A lightweight Layer-3 TUN/UDP VPN built in Go using ChaCha20-Poly1305 AEAD encryption, 64-bit sliding-window anti-replay protection, thread-safe peer routing, keepalive/dead-peer detection, and X25519 + HKDF-SHA256 key derivation/rotation.

## Architecture

```text
cmd/myvpn/main.go        Entry point (calls internal/cli.Execute)
internal/cli/            Cobra commands (server, client) & tunnel runner
internal/config/         Env-backed Config struct and validation
internal/protocol/       13-byte BigEndian wire header framing
internal/crypto/         ChaCha20-Poly1305 AEAD, X25519 ECDH, HKDF-SHA256, SessionManager
internal/replay/         64-bit sliding-window anti-replay bitmap
internal/tun/            songgao/water wrapper, sync.Pool buffers, ip/sysctl/iptables builders
internal/transport/      UDP sockets, TUN<->UDP tunnel loop, PeerTable, keepalive & DPD loops
```

## Build & Test

```bash
go build -o myvpn ./cmd/myvpn
go test -race -v ./...
```

## Configuration

Every setting can be passed as a CLI flag or via environment variable (CLI flags override env vars):

| Flag | Env Var | Default (server / client) | Description |
| --- | --- | --- | --- |
| `--listen` | `VPN_LISTEN` | `:51820` / n/a | Server UDP listen address |
| `--endpoint` | `VPN_ENDPOINT` | n/a / `""` | Client target server UDP address |
| `--tun` | `TUN_NAME` | `tun0` | TUN interface name |
| `--cidr` | `VPN_CIDR` | `10.9.0.1/24` / `10.9.0.2/24` | Virtual interface IP/CIDR |
| `--mtu` | `VPN_MTU` | `1420` | TUN interface MTU (`1280`–`1420`) |
| `--psk` | `VPN_PSK` | `""` | Pre-shared key (64 hex chars / 32 bytes) |
| `--out-iface` | n/a | `""` | Optional server outbound interface for IPv4 NAT masquerading |

## Usage

Generate a shared 32-byte hex PSK:

```bash
export VPN_PSK=$(openssl rand -hex 32)
echo "$VPN_PSK"
```

### Server

```bash
sudo ./myvpn server \
  --listen :51820 \
  --tun tun0 \
  --cidr 10.9.0.1/24 \
  --mtu 1420 \
  --psk "$VPN_PSK"
```

Add `--out-iface eth0` to also enable `net.ipv4.ip_forward=1` and NAT masquerading.

### Client

```bash
sudo ./myvpn client \
  --endpoint <SERVER_IP>:51820 \
  --tun tun0 \
  --cidr 10.9.0.2/24 \
  --mtu 1420 \
  --psk "$VPN_PSK"
```

Note: `sudo` strips environment variables by default, so pass `--psk "$VPN_PSK"` explicitly (or use `sudo -E`).

## Local Testing (Single Linux Host via `ip netns`)

```bash
# Setup isolated client namespace
sudo ip netns add vpnclient
sudo ip link add veth-host type veth peer name veth-ns
sudo ip link set veth-ns netns vpnclient
sudo ip addr add 192.168.100.1/24 dev veth-host
sudo ip link set veth-host up
sudo ip netns exec vpnclient ip addr add 192.168.100.2/24 dev veth-ns
sudo ip netns exec vpnclient ip link set veth-ns up
sudo ip netns exec vpnclient ip link set lo up

# Terminal 1: server
sudo ./myvpn server --listen 192.168.100.1:51820 --tun tun0 --cidr 10.9.0.1/24 --mtu 1420 --psk "$VPN_PSK"

# Terminal 2: client
sudo ip netns exec vpnclient ./myvpn client --endpoint 192.168.100.1:51820 --tun tun0 --cidr 10.9.0.2/24 --mtu 1420 --psk "$VPN_PSK"

# Terminal 3: verify tunnel connectivity
sudo ip netns exec vpnclient ping -c 4 10.9.0.1
```

Cleanup:

```bash
sudo ip netns del vpnclient
sudo ip link del veth-host
```

## Final Verification Checks

- **Verify encrypted UDP traffic with `tcpdump`:**
  ```bash
  sudo tcpdump -i veth-host -X udp port 51820
  ```
  Run `ping` inside `vpnclient` and confirm payloads appear as random ciphertext rather than plaintext ICMP strings.
- **Test large data transfers & reconnection:**
  Use `iperf3` or `nc` over `10.9.0.1`, stop/restart the client process, and confirm traffic resumes cleanly.
