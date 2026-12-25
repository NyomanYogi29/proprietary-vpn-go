package protocol

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// VPN packet types sent over UDP.
const (
	PacketTypeHandshakeInit byte = 1
	PacketTypeHandshakeResp byte = 2
	PacketTypeData          byte = 3
	PacketTypeKeepalive     byte = 4
)

// Wire header layout (13 bytes, BigEndian):
// [0]     Type    (1 byte)
// [1:5]   PeerID  (4 bytes, uint32)
// [5:13]  Counter (8 bytes, uint64)
const HeaderSize = 1 + 4 + 8

var (
	ErrBufferTooShort    = errors.New("buffer too short for packet header")
	ErrInvalidPacketType = errors.New("invalid packet type")
)

type Header struct {
	Type    byte   // Packet type constant (Handshake, Data, Keepalive)
	PeerID  uint32 // Sender peer identifier
	Counter uint64 // Monotonic packet counter (nonce + anti-replay)
}

func isValidPacketType(t byte) bool {
	switch t {
	case PacketTypeHandshakeInit,
		PacketTypeHandshakeResp,
		PacketTypeData,
		PacketTypeKeepalive:
		return true
	default:
		return false
	}
}

// Encode writes the header in BigEndian order into dst.
// Caller must provide a slice of at least HeaderSize bytes.
func (h Header) Encode(dst []byte) error {
	if !isValidPacketType(h.Type) {
		return fmt.Errorf("%w: %d", ErrInvalidPacketType, h.Type)
	}
	if len(dst) < HeaderSize {
		return fmt.Errorf("%w: got %d bytes, need at least %d", ErrBufferTooShort, len(dst), HeaderSize)
	}

	dst[0] = h.Type
	binary.BigEndian.PutUint32(dst[1:5], h.PeerID)
	binary.BigEndian.PutUint64(dst[5:13], h.Counter)
	return nil
}

// EncodeHeader allocates a HeaderSize slice and encodes h into it.
func EncodeHeader(h Header) ([]byte, error) {
	buf := make([]byte, HeaderSize)
	if err := h.Encode(buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// DecodeHeader parses the first HeaderSize bytes of src as a BigEndian Header.
func DecodeHeader(src []byte) (Header, error) {
	if len(src) < HeaderSize {
		return Header{}, fmt.Errorf("%w: got %d bytes, need at least %d", ErrBufferTooShort, len(src), HeaderSize)
	}

	h := Header{
		Type:    src[0],
		PeerID:  binary.BigEndian.Uint32(src[1:5]),
		Counter: binary.BigEndian.Uint64(src[5:13]),
	}
	if !isValidPacketType(h.Type) {
		return Header{}, fmt.Errorf("%w: %d", ErrInvalidPacketType, h.Type)
	}

	return h, nil
}

// EncodePacket serializes header followed by payload into a single byte slice.
func EncodePacket(h Header, payload []byte) ([]byte, error) {
	buf := make([]byte, HeaderSize+len(payload))
	if err := h.Encode(buf); err != nil {
		return nil, err
	}
	copy(buf[HeaderSize:], payload)
	return buf, nil
}

// DecodePacket splits src into its Header and remaining payload bytes.
func DecodePacket(src []byte) (Header, []byte, error) {
	h, err := DecodeHeader(src)
	if err != nil {
		return Header{}, nil, err
	}
	return h, src[HeaderSize:], nil
}
