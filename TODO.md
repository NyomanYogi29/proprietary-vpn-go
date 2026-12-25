# Milestones

1. Project Setup & Configuration
- [X] Organize Go project directories (`cmd/`, `internal/`)
- [X] Build CLI config parser for server and client
- [X] Validate subnet, port, and MTU parameters
- [X] Write unit tests for config parsing and validation

2. Wire Protocol & Framing
- [X] Define VPN packet type constants
- [X] Create packet header struct (`Type`, `PeerID`, `Counter`)
- [X] Implement BigEndian header encode and decode functions
- [X] Write unit tests for packet serialization

3. ChaCha20-Poly1305 Encryption (AEAD)
- [x] Wrap cipher initialization from a 32-byte key
- [x] Generate unique nonces from 64-bit packet counters
- [x] Implement encrypt and decrypt with header AAD
- [x] Write unit tests for roundtrip and tampered tags

4. Anti-Replay Protection
- [x] Build sliding window using a 64-bit bitmap
- [x] Reject duplicate packets and expired counters
- [x] Accept out-of-order packets within the active window
- [x] Write unit tests for replay and reordering

5. TUN Interface & OS Networking
- [x] Wrap `songgao/water` with a `sync.Pool` buffer
- [x] Configure IP address and MTU on `tun0`
- [x] Enable IP forwarding and NAT on server
- [x] Handle errors when opening the TUN interface
- [x] Write unit tests for netcfg builders and pool

6. UDP Transport & MVP Loop (1-to-1)
- [x] Create UDP sockets for client and server
- [x] Connect TUN reader goroutine to encrypted UDP
- [x] Connect UDP reader goroutine to decrypted TUN
- [x] Implement graceful shutdown using `context` and signals
- [x] Write unit tests for encrypted UDP loopback flow
- [x] Verify connectivity with `ping` through the tunnel

7. Multi-Client & Peer Routing Table
- [x] Define `Peer` struct with virtual IP and endpoint
- [x] Implement thread-safe routing table using `sync.RWMutex`
- [x] Update peer UDP endpoints automatically during roaming
- [x] Write unit tests run with `-race` flag

8. Keepalive & Dead Peer Detection
- [x] Send encrypted keepalive packets using `time.Ticker`
- [x] Track last seen timestamp for each active peer
- [x] Remove stale peer sessions after timeout expires
- [x] Write unit tests for keepalive and timeout cleanup

9. Handshake & Key Rotation (X25519)
- [x] Implement X25519 ECDH key exchange per session
- [x] Derive session keys using HKDF-SHA256
- [x] Add periodic key rotation for forward secrecy
- [x] Write unit tests for client-server handshake flow

10. Final Verification & Documentation
- [x] Verify UDP packets are encrypted using `tcpdump`
- [x] Test large data transfers and client reconnection
- [x] Document build, configuration, and usage instructions

11. Upcoming (Production Hardening)
- [ ] Wire X25519 handshake, `SessionManager`, and `PeerTable` into `tunnel.go` for seamless multi-client and reconnect
- [ ] Add full-tunnel routing (default route via `tun0`) and kill switch (`nftables`/`iptables`)
- [ ] Add DNS leak protection and split tunneling
