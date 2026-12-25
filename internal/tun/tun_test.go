package tun

import "testing"

func TestBufferPool(t *testing.T) {
	pool := NewBufferPool(1500)

	buf := pool.Get()
	if len(buf) != 1500 || cap(buf) != 1500 {
		t.Fatalf("Get() len=%d cap=%d, want 1500/1500", len(buf), cap(buf))
	}

	// Simulate a shorter read, return it, and confirm length resets on next Get.
	short := buf[:128]
	pool.Put(short)

	reused := pool.Get()
	if len(reused) != 1500 {
		t.Fatalf("reused Get() len=%d, want 1500", len(reused))
	}

	// Undersized buffer should be ignored safely.
	pool.Put(make([]byte, 64))
	next := pool.Get()
	if len(next) != 1500 {
		t.Fatalf("after undersized Put, Get() len=%d, want 1500", len(next))
	}
}

func TestBufferPoolDefaultSize(t *testing.T) {
	pool := NewBufferPool(0)
	buf := pool.Get()
	if len(buf) != DefaultBufferSize {
		t.Fatalf("Get() len=%d, want default %d", len(buf), DefaultBufferSize)
	}
}

func TestConfigureInterfaceCmds(t *testing.T) {
	cmds, err := ConfigureInterfaceCmds("tun0", "10.9.0.1/24", 1420)
	if err != nil {
		t.Fatalf("ConfigureInterfaceCmds() unexpected error: %v", err)
	}
	if len(cmds) != 2 {
		t.Fatalf("got %d commands, want 2", len(cmds))
	}

	want0 := "ip addr add 10.9.0.1/24 dev tun0"
	want1 := "ip link set dev tun0 mtu 1420 up"
	if cmds[0].String() != want0 {
		t.Fatalf("cmd[0] = %q, want %q", cmds[0].String(), want0)
	}
	if cmds[1].String() != want1 {
		t.Fatalf("cmd[1] = %q, want %q", cmds[1].String(), want1)
	}
}

func TestConfigureInterfaceCmdsErrors(t *testing.T) {
	tests := []struct {
		name  string
		iface string
		cidr  string
		mtu   int
	}{
		{name: "empty iface", iface: "", cidr: "10.9.0.1/24", mtu: 1420},
		{name: "invalid cidr", iface: "tun0", cidr: "10.9.0.1", mtu: 1420},
		{name: "non-positive mtu", iface: "tun0", cidr: "10.9.0.1/24", mtu: 0},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ConfigureInterfaceCmds(tc.iface, tc.cidr, tc.mtu); err == nil {
				t.Fatalf("expected error for %+v", tc)
			}
		})
	}
}

func TestEnableNATCmds(t *testing.T) {
	cmds, err := EnableNATCmds("10.9.0.1/24", "eth0")
	if err != nil {
		t.Fatalf("EnableNATCmds() unexpected error: %v", err)
	}
	if len(cmds) != 2 {
		t.Fatalf("got %d commands, want 2", len(cmds))
	}

	want0 := "sysctl -w net.ipv4.ip_forward=1"
	want1 := "iptables -t nat -A POSTROUTING -s 10.9.0.0/24 -o eth0 -j MASQUERADE"
	if cmds[0].String() != want0 {
		t.Fatalf("cmd[0] = %q, want %q", cmds[0].String(), want0)
	}
	if cmds[1].String() != want1 {
		t.Fatalf("cmd[1] = %q, want %q", cmds[1].String(), want1)
	}

	if _, err := EnableNATCmds("bad-cidr", "eth0"); err == nil {
		t.Fatalf("expected error for invalid cidr")
	}
	if _, err := EnableNATCmds("10.9.0.1/24", ""); err == nil {
		t.Fatalf("expected error for empty outbound interface")
	}
}
