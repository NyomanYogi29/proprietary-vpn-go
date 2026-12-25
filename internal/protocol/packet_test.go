package protocol

import (
	"bytes"
	"errors"
	"math"
	"testing"
)

func TestHeaderRoundtrip(t *testing.T) {
	tests := []struct {
		name   string
		header Header
	}{
		{
			name: "handshake init",
			header: Header{
				Type:    PacketTypeHandshakeInit,
				PeerID:  1,
				Counter: 0,
			},
		},
		{
			name: "handshake resp",
			header: Header{
				Type:    PacketTypeHandshakeResp,
				PeerID:  42,
				Counter: 1,
			},
		},
		{
			name: "data max values",
			header: Header{
				Type:    PacketTypeData,
				PeerID:  math.MaxUint32,
				Counter: math.MaxUint64,
			},
		},
		{
			name: "keepalive",
			header: Header{
				Type:    PacketTypeKeepalive,
				PeerID:  0,
				Counter: 123456789,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			encoded, err := EncodeHeader(tc.header)
			if err != nil {
				t.Fatalf("EncodeHeader() unexpected error: %v", err)
			}
			if len(encoded) != HeaderSize {
				t.Fatalf("EncodeHeader() len = %d, want %d", len(encoded), HeaderSize)
			}

			decoded, err := DecodeHeader(encoded)
			if err != nil {
				t.Fatalf("DecodeHeader() unexpected error: %v", err)
			}
			if decoded != tc.header {
				t.Fatalf("DecodeHeader() = %+v, want %+v", decoded, tc.header)
			}
		})
	}
}

func TestHeaderBigEndianLayout(t *testing.T) {
	h := Header{
		Type:    PacketTypeData,
		PeerID:  0x01020304,
		Counter: 0x05060708090A0B0C,
	}

	got, err := EncodeHeader(h)
	if err != nil {
		t.Fatalf("EncodeHeader() unexpected error: %v", err)
	}

	want := []byte{
		PacketTypeData,
		0x01, 0x02, 0x03, 0x04,
		0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C,
	}

	if !bytes.Equal(got, want) {
		t.Fatalf("EncodeHeader() bytes = %x, want %x", got, want)
	}
}

func TestHeaderErrors(t *testing.T) {
	tests := []struct {
		name    string
		fn      func() error
		wantErr error
	}{
		{
			name: "encode buffer too short",
			fn: func() error {
				h := Header{Type: PacketTypeData}
				return h.Encode(make([]byte, HeaderSize-1))
			},
			wantErr: ErrBufferTooShort,
		},
		{
			name: "encode invalid packet type",
			fn: func() error {
				_, err := EncodeHeader(Header{Type: 99})
				return err
			},
			wantErr: ErrInvalidPacketType,
		},
		{
			name: "decode buffer too short",
			fn: func() error {
				_, err := DecodeHeader(make([]byte, HeaderSize-1))
				return err
			},
			wantErr: ErrBufferTooShort,
		},
		{
			name: "decode invalid packet type",
			fn: func() error {
				raw := make([]byte, HeaderSize)
				raw[0] = 0
				_, err := DecodeHeader(raw)
				return err
			},
			wantErr: ErrInvalidPacketType,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.fn()
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got error %v, want %v", err, tc.wantErr)
			}
		})
	}
}

func TestPacketRoundtrip(t *testing.T) {
	tests := []struct {
		name    string
		header  Header
		payload []byte
	}{
		{
			name: "data packet with payload",
			header: Header{
				Type:    PacketTypeData,
				PeerID:  7,
				Counter: 42,
			},
			payload: []byte("hello vpn tunnel"),
		},
		{
			name: "keepalive with empty payload",
			header: Header{
				Type:    PacketTypeKeepalive,
				PeerID:  7,
				Counter: 43,
			},
			payload: nil,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := EncodePacket(tc.header, tc.payload)
			if err != nil {
				t.Fatalf("EncodePacket() unexpected error: %v", err)
			}

			gotHeader, gotPayload, err := DecodePacket(raw)
			if err != nil {
				t.Fatalf("DecodePacket() unexpected error: %v", err)
			}
			if gotHeader != tc.header {
				t.Fatalf("DecodePacket() header = %+v, want %+v", gotHeader, tc.header)
			}
			if !bytes.Equal(gotPayload, tc.payload) {
				t.Fatalf("DecodePacket() payload = %q, want %q", gotPayload, tc.payload)
			}
		})
	}
}
