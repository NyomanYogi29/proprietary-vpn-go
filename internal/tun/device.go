package tun

import (
	"errors"
	"fmt"
	"os"
	"syscall"

	"github.com/songgao/water"
)

// Device wraps a songgao/water TUN interface with a reusable buffer pool.
type Device struct {
	iface *water.Interface
	pool  *BufferPool
	name  string
}

// Open creates or opens a TUN interface with the given name and buffer size.
func Open(name string, bufSize int) (*Device, error) {
	cfg := water.Config{
		DeviceType: water.TUN,
	}
	cfg.Name = name

	iface, err := water.New(cfg)
	if err != nil {
		if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EPERM) {
			return nil, fmt.Errorf("open tun %q: permission denied (run as root or grant CAP_NET_ADMIN): %w", name, err)
		}
		return nil, fmt.Errorf("open tun %q: %w", name, err)
	}

	return &Device{
		iface: iface,
		pool:  NewBufferPool(bufSize),
		name:  iface.Name(),
	}, nil
}

func (d *Device) Name() string {
	return d.name
}

// ReadPacket reads a single IP packet into a pooled buffer.
// Caller must pass the returned slice to ReleasePacket when done.
func (d *Device) ReadPacket() ([]byte, error) {
	buf := d.pool.Get()
	n, err := d.iface.Read(buf)
	if err != nil {
		d.pool.Put(buf)
		return nil, err
	}
	return buf[:n], nil
}

// ReleasePacket returns a buffer previously obtained from ReadPacket back to the pool.
func (d *Device) ReleasePacket(buf []byte) {
	d.pool.Put(buf)
}

func (d *Device) WritePacket(pkt []byte) (int, error) {
	return d.iface.Write(pkt)
}

func (d *Device) Close() error {
	if d.iface == nil {
		return nil
	}
	return d.iface.Close()
}
