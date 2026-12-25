package transport

import (
	"net"
	"net/netip"
	"sync"
	"time"
)

// Peer represents a connected VPN client tracked by the server routing table.
type Peer struct {
	ID        uint32
	VirtualIP netip.Addr
	Endpoint  *net.UDPAddr
	LastSeen  time.Time
}

func clonePeer(p *Peer) Peer {
	cp := *p
	if p.Endpoint != nil {
		cp.Endpoint = &net.UDPAddr{
			IP:   append(net.IP(nil), p.Endpoint.IP...),
			Port: p.Endpoint.Port,
			Zone: p.Endpoint.Zone,
		}
	}
	return cp
}

// PeerTable is a thread-safe routing table mapping peer IDs and virtual IPs to UDP endpoints.
type PeerTable struct {
	mu   sync.RWMutex
	byID map[uint32]*Peer
	byIP map[netip.Addr]*Peer
}

func NewPeerTable() *PeerTable {
	return &PeerTable{
		byID: make(map[uint32]*Peer),
		byIP: make(map[netip.Addr]*Peer),
	}
}

// Upsert inserts or replaces a peer entry and updates both ID and VirtualIP indexes.
func (pt *PeerTable) Upsert(peer Peer) {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	if old, ok := pt.byID[peer.ID]; ok && old.VirtualIP.IsValid() && old.VirtualIP != peer.VirtualIP {
		delete(pt.byIP, old.VirtualIP)
	}

	cp := clonePeer(&peer)
	if cp.LastSeen.IsZero() {
		cp.LastSeen = time.Now()
	}

	pt.byID[cp.ID] = &cp
	if cp.VirtualIP.IsValid() {
		pt.byIP[cp.VirtualIP] = &cp
	}
}

// GetByID returns a snapshot copy of the peer with the given ID.
func (pt *PeerTable) GetByID(id uint32) (Peer, bool) {
	pt.mu.RLock()
	defer pt.mu.RUnlock()

	p, ok := pt.byID[id]
	if !ok {
		return Peer{}, false
	}
	return clonePeer(p), true
}

// GetByIP returns a snapshot copy of the peer owning virtualIP.
func (pt *PeerTable) GetByIP(ip netip.Addr) (Peer, bool) {
	pt.mu.RLock()
	defer pt.mu.RUnlock()

	p, ok := pt.byIP[ip]
	if !ok {
		return Peer{}, false
	}
	return clonePeer(p), true
}

// UpdateEndpoint updates a peer's UDP endpoint (e.g. during roaming) and refreshes LastSeen.
func (pt *PeerTable) UpdateEndpoint(id uint32, endpoint *net.UDPAddr, now time.Time) bool {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	p, ok := pt.byID[id]
	if !ok {
		return false
	}

	if endpoint != nil {
		p.Endpoint = &net.UDPAddr{
			IP:   append(net.IP(nil), endpoint.IP...),
			Port: endpoint.Port,
			Zone: endpoint.Zone,
		}
	}
	p.LastSeen = now
	return true
}

// Touch refreshes a peer's LastSeen timestamp.
func (pt *PeerTable) Touch(id uint32, now time.Time) bool {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	p, ok := pt.byID[id]
	if !ok {
		return false
	}
	p.LastSeen = now
	return true
}

// Remove deletes a peer from both indexes.
func (pt *PeerTable) Remove(id uint32) bool {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	p, ok := pt.byID[id]
	if !ok {
		return false
	}
	delete(pt.byID, id)
	if p.VirtualIP.IsValid() {
		delete(pt.byIP, p.VirtualIP)
	}
	return true
}

// RemoveStale deletes all peers whose LastSeen is older than timeout relative to now
// and returns snapshots of the removed peers.
func (pt *PeerTable) RemoveStale(timeout time.Duration, now time.Time) []Peer {
	pt.mu.Lock()
	defer pt.mu.Unlock()

	var removed []Peer
	for id, p := range pt.byID {
		if now.Sub(p.LastSeen) > timeout {
			removed = append(removed, clonePeer(p))
			delete(pt.byID, id)
			if p.VirtualIP.IsValid() {
				delete(pt.byIP, p.VirtualIP)
			}
		}
	}
	return removed
}

func (pt *PeerTable) Len() int {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	return len(pt.byID)
}
