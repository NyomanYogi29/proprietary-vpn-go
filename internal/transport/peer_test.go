package transport

import (
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestPeerTableUpsertAndLookup(t *testing.T) {
	pt := NewPeerTable()
	ip := netip.MustParseAddr("10.9.0.2")
	ep := &net.UDPAddr{IP: net.ParseIP("203.0.113.10"), Port: 51820}
	now := time.Now()

	pt.Upsert(Peer{
		ID:        1,
		VirtualIP: ip,
		Endpoint:  ep,
		LastSeen:  now,
	})

	byID, ok := pt.GetByID(1)
	if !ok {
		t.Fatalf("expected peer 1 to exist")
	}
	if byID.VirtualIP != ip || byID.Endpoint.String() != ep.String() {
		t.Fatalf("unexpected peer snapshot: %+v", byID)
	}

	byIP, ok := pt.GetByIP(ip)
	if !ok {
		t.Fatalf("expected peer lookup by IP %s to succeed", ip)
	}
	if byIP.ID != 1 {
		t.Fatalf("got peer ID %d, want 1", byIP.ID)
	}
}

func TestPeerTableRoamingUpdate(t *testing.T) {
	pt := NewPeerTable()
	ip := netip.MustParseAddr("10.9.0.2")
	t0 := time.Now()

	pt.Upsert(Peer{
		ID:        7,
		VirtualIP: ip,
		Endpoint:  &net.UDPAddr{IP: net.ParseIP("198.51.100.1"), Port: 40000},
		LastSeen:  t0,
	})

	newEP := &net.UDPAddr{IP: net.ParseIP("198.51.100.99"), Port: 51234}
	t1 := t0.Add(10 * time.Second)
	if !pt.UpdateEndpoint(7, newEP, t1) {
		t.Fatalf("expected UpdateEndpoint to return true")
	}

	got, ok := pt.GetByID(7)
	if !ok {
		t.Fatalf("expected peer 7 to exist")
	}
	if got.Endpoint.String() != newEP.String() {
		t.Fatalf("endpoint = %s, want %s", got.Endpoint, newEP)
	}
	if !got.LastSeen.Equal(t1) {
		t.Fatalf("LastSeen = %v, want %v", got.LastSeen, t1)
	}

	if pt.UpdateEndpoint(999, newEP, t1) {
		t.Fatalf("expected UpdateEndpoint on missing peer to return false")
	}
}

func TestPeerTableConcurrentAccess(t *testing.T) {
	pt := NewPeerTable()
	var wg sync.WaitGroup

	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id uint32) {
			defer wg.Done()
			ip := netip.MustParseAddr(fmt.Sprintf("10.9.0.%d", id+2))
			for j := 0; j < 100; j++ {
				ep := &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 50000 + j}
				pt.Upsert(Peer{
					ID:        id,
					VirtualIP: ip,
					Endpoint:  ep,
					LastSeen:  time.Now(),
				})
				_, _ = pt.GetByID(id)
				_, _ = pt.GetByIP(ip)
				pt.UpdateEndpoint(id, ep, time.Now())
			}
		}(uint32(i))
	}

	wg.Wait()
	if pt.Len() != 16 {
		t.Fatalf("Len() = %d, want 16", pt.Len())
	}
}
