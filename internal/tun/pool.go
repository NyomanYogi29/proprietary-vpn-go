package tun

import "sync"

// DefaultBufferSize is large enough for a standard MTU packet plus VPN overhead.
const DefaultBufferSize = 2048

// BufferPool reuses fixed-size byte slices to reduce GC pressure in the TUN loop.
type BufferPool struct {
	size int
	pool sync.Pool
}

func NewBufferPool(size int) *BufferPool {
	if size <= 0 {
		size = DefaultBufferSize
	}
	return &BufferPool{
		size: size,
		pool: sync.Pool{
			New: func() any {
				buf := make([]byte, size)
				return &buf
			},
		},
	}
}

// Get returns a buffer with length and capacity equal to the pool size.
func (p *BufferPool) Get() []byte {
	bp := p.pool.Get().(*[]byte)
	return (*bp)[:p.size]
}

// Put returns buf to the pool. Buffers smaller than the pool size are dropped.
func (p *BufferPool) Put(buf []byte) {
	if cap(buf) < p.size {
		return
	}
	buf = buf[:p.size]
	p.pool.Put(&buf)
}
