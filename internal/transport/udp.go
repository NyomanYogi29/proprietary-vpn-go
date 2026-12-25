package transport

import (
	"fmt"
	"net"
)

// ListenUDP resolves addr and binds a UDP socket for receiving packets in server mode.
func ListenUDP(addr string) (*net.UDPConn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("resolve udp listen addr %q: %w", addr, err)
	}

	conn, err := net.ListenUDP("udp", udpAddr)
	if err != nil {
		return nil, fmt.Errorf("listen udp %q: %w", addr, err)
	}
	return conn, nil
}

// DialUDP resolves endpoint and returns a connected UDP socket for client mode.
func DialUDP(endpoint string) (*net.UDPConn, error) {
	udpAddr, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return nil, fmt.Errorf("resolve udp endpoint %q: %w", endpoint, err)
	}

	conn, err := net.DialUDP("udp", nil, udpAddr)
	if err != nil {
		return nil, fmt.Errorf("dial udp %q: %w", endpoint, err)
	}
	return conn, nil
}
