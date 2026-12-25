# Milestones

1. Project Setup & Configuration
- [X] Organize Go project directories (`cmd/`, `internal/`)
- [X] Build CLI config parser for server and client
- [X] Validate subnet, port, and MTU parameters
- [X] Write unit tests for config parsing and validation

2. Wire Protocol & Framing
- [ ] Define VPN packet type constants
- [ ] Create packet header struct (`Type`, `PeerID`, `Counter`)
- [ ] Implement BigEndian header encode and decode functions
- [ ] Write unit tests for packet serialization

3. ChaCha20-Poly1305 Encryption (AEAD)
- [ ] Wrap cipher initialization from a 32-byte key
- [ ] Generate unique nonces from 64-bit packet counters
- [ ] Implement encrypt and decrypt with header AAD
- [ ] Write unit tests for roundtrip and tampered tags

4. Anti-Replay Protection
- [ ] Build sliding window using a 64-bit bitmap
- [ ] Reject duplicate packets and expired counters
- [ ] Accept out-of-order packets within the active window
- [ ] Write unit tests for replay and reordering

5. TUN Interface & OS Networking
- [ ] Wrap `songgao/water` with a `sync.Pool` buffer
- [ ] Configure IP address and MTU on `tun0`
- [ ] Enable IP forwarding and NAT on server
- [ ] Handle errors when opening the TUN interface
- [ ] Write unit tests for netcfg builders and pool

6. UDP Transport & MVP Loop (1-to-1)
- [ ] Create UDP sockets for client and server
- [ ] Connect TUN reader goroutine to encrypted UDP
- [ ] Connect UDP reader goroutine to decrypted TUN
- [ ] Implement graceful shutdown using `context` and signals
- [ ] Write unit tests for encrypted UDP loopback flow
- [ ] Verify connectivity with `ping` through the tunnel

7. Multi-Client & Peer Routing Table
- [ ] Define `Peer` struct with virtual IP and endpoint
- [ ] Implement thread-safe routing table using `sync.RWMutex`
- [ ] Update peer UDP endpoints automatically during roaming
- [ ] Write unit tests run with `-race` flag

8. Keepalive & Dead Peer Detection
- [ ] Send encrypted keepalive packets using `time.Ticker`
- [ ] Track last seen timestamp for each active peer
- [ ] Remove stale peer sessions after timeout expires
- [ ] Write unit tests for keepalive and timeout cleanup

9. Handshake & Key Rotation (X25519)
- [ ] Implement X25519 ECDH key exchange per session
- [ ] Derive session keys using HKDF-SHA256
- [ ] Add periodic key rotation for forward secrecy
- [ ] Write unit tests for client-server handshake flow

10. Final Verification & Documentation
- [ ] Verify UDP packets are encrypted using `tcpdump`
- [ ] Test large data transfers and client reconnection
- [ ] Document build, configuration, and usage instructions
