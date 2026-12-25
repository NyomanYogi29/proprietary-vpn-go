package tun

import (
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
)

// CommandSpec describes an OS networking command without executing it,
// keeping command construction easy to unit test.
type CommandSpec struct {
	Name string
	Args []string
}

func (c CommandSpec) String() string {
	return strings.TrimSpace(c.Name + " " + strings.Join(c.Args, " "))
}

// ConfigureInterfaceCmds builds Linux ip commands to assign cidr, set mtu, and bring up the interface.
func ConfigureInterfaceCmds(name, cidr string, mtu int) ([]CommandSpec, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("tun interface name is required")
	}
	if _, err := netip.ParsePrefix(cidr); err != nil {
		return nil, fmt.Errorf("invalid cidr %q: %w", cidr, err)
	}
	if mtu <= 0 {
		return nil, fmt.Errorf("invalid mtu %d: must be positive", mtu)
	}

	return []CommandSpec{
		{
			Name: "ip",
			Args: []string{"addr", "add", cidr, "dev", name},
		},
		{
			Name: "ip",
			Args: []string{"link", "set", "dev", name, "mtu", strconv.Itoa(mtu), "up"},
		},
	}, nil
}

// EnableIPForwardCmd builds the sysctl command to enable IPv4 forwarding.
func EnableIPForwardCmd() CommandSpec {
	return CommandSpec{
		Name: "sysctl",
		Args: []string{"-w", "net.ipv4.ip_forward=1"},
	}
}

// EnableNATCmds builds iptables commands to masquerade traffic from the VPN subnet out via outIface.
func EnableNATCmds(cidr, outIface string) ([]CommandSpec, error) {
	prefix, err := netip.ParsePrefix(cidr)
	if err != nil {
		return nil, fmt.Errorf("invalid cidr %q: %w", cidr, err)
	}
	if strings.TrimSpace(outIface) == "" {
		return nil, errors.New("outbound interface name is required")
	}

	// Normalize host IP to its network subnet (e.g. 10.9.0.1/24 -> 10.9.0.0/24).
	subnet := prefix.Masked().String()

	return []CommandSpec{
		EnableIPForwardCmd(),
		{
			Name: "iptables",
			Args: []string{"-t", "nat", "-A", "POSTROUTING", "-s", subnet, "-o", outIface, "-j", "MASQUERADE"},
		},
	}, nil
}

// ApplyCommands executes each CommandSpec sequentially and returns stderr on failure.
func ApplyCommands(cmds []CommandSpec) error {
	for _, spec := range cmds {
		cmd := exec.Command(spec.Name, spec.Args...)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			msg := strings.TrimSpace(stderr.String())
			if msg != "" {
				return fmt.Errorf("command %q failed: %s: %w", spec.String(), msg, err)
			}
			return fmt.Errorf("command %q failed: %w", spec.String(), err)
		}
	}
	return nil
}

// ConfigureInterface assigns IP/CIDR, sets MTU, and brings up the TUN device.
func ConfigureInterface(name, cidr string, mtu int) error {
	cmds, err := ConfigureInterfaceCmds(name, cidr, mtu)
	if err != nil {
		return err
	}
	return ApplyCommands(cmds)
}

// EnableServerNAT enables IPv4 forwarding and configures NAT masquerading for the VPN subnet.
func EnableServerNAT(cidr, outIface string) error {
	cmds, err := EnableNATCmds(cidr, outIface)
	if err != nil {
		return err
	}
	return ApplyCommands(cmds)
}
