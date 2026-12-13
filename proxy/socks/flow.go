package socks

// bpf2socks "flow metadata": instead of a SOCKS handshake the bridge prefixes each TCP stream, and
// every UDP datagram, with a PROXY v2 header carrying the original source, destination, a shared
// token and the owner UID (TLV 0xe0). Wire format: native/bpf2socks/core/flow_metadata.h.

import (
	"bytes"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
)

const (
	flowUsername   = "__asterisk_flow_v1" // the account that enables this mode; its password is the token
	flowUnknownUID = ^uint32(0)           // forwarded (tethered) traffic
	flowTokenLen   = 32
	flowTLVLen     = 40 // type, length (2), version, token, uid
)

var flowSignature = []byte("\r\n\r\n\x00\r\nQUIT\n")

var errBadFlow = errors.New("invalid flow metadata")

type flowHeader struct {
	source, destination netip.AddrPort
	uid                 uint32
}

// parseFlow reads the header at the start of b and returns it with its length.
func parseFlow(b []byte, udp bool, token string) (flowHeader, int, error) {
	var h flowHeader
	if len(b) < 16 || !bytes.Equal(b[:12], flowSignature) || b[12] != 0x21 || b[14] != 0 {
		return h, 0, errBadFlow
	}
	proto := byte(1)
	if udp {
		proto = 2
	}
	var width int
	switch b[13] {
	case 0x10 | proto:
		width = 4
	case 0x20 | proto:
		width = 16
	default:
		return h, 0, errBadFlow
	}
	n := 2*width + 4
	size := 16 + n + flowTLVLen
	if int(b[15]) != n+flowTLVLen || len(b) < size {
		return h, 0, errBadFlow
	}
	tlv := b[16+n : size]
	if tlv[0] != 0xe0 || tlv[1] != 0 || tlv[2] != flowTLVLen-3 || tlv[3] != 1 ||
		len(token) != flowTokenLen || subtle.ConstantTimeCompare(tlv[4:36], []byte(token)) != 1 {
		return h, 0, errBadFlow
	}
	src, _ := netip.AddrFromSlice(b[16 : 16+width])
	dst, _ := netip.AddrFromSlice(b[16+width : 16+2*width])
	ports := b[16+2*width:]
	h.source = netip.AddrPortFrom(src, binary.BigEndian.Uint16(ports))
	h.destination = netip.AddrPortFrom(dst, binary.BigEndian.Uint16(ports[2:]))
	h.uid = binary.BigEndian.Uint32(tlv[36:])
	return h, size, nil
}

// readFlow reads one TCP header from a stream without consuming any payload.
func readFlow(r io.Reader, token string) (flowHeader, error) {
	b := make([]byte, 16, 16+36+flowTLVLen)
	if _, err := io.ReadFull(r, b); err != nil {
		return flowHeader{}, err
	}
	rest := int(b[15])
	if b[14] != 0 || rest > cap(b)-16 {
		return flowHeader{}, errBadFlow
	}
	b = b[:16+rest]
	if _, err := io.ReadFull(r, b[16:]); err != nil {
		return flowHeader{}, err
	}
	h, _, err := parseFlow(b, false, token)
	return h, err
}

// encodeFlowReply builds a UDP reply: the header's source is the remote peer. The bridge checks
// the token but ignores the destination, which is zeroed when its family differs.
func encodeFlowReply(peer, client netip.AddrPort, payload []byte, token string) []byte {
	src, dst := peer.Addr().Unmap(), client.Addr().Unmap()
	width, family := 4, byte(0x12)
	if src.Is6() {
		width, family = 16, 0x22
	}
	n := 2*width + 4
	b := make([]byte, 16+n+flowTLVLen, 16+n+flowTLVLen+len(payload))
	copy(b, flowSignature)
	b[12], b[13], b[15] = 0x21, family, byte(n+flowTLVLen)
	copy(b[16:], src.AsSlice())
	if dst.BitLen() == src.BitLen() {
		copy(b[16+width:], dst.AsSlice())
	}
	binary.BigEndian.PutUint16(b[16+2*width:], peer.Port())
	binary.BigEndian.PutUint16(b[18+2*width:], client.Port())
	tlv := b[16+n:]
	tlv[0], tlv[2], tlv[3] = 0xe0, flowTLVLen-3, 1
	copy(tlv[4:36], token)
	binary.BigEndian.PutUint32(tlv[36:], flowUnknownUID)
	return append(b, payload...)
}
