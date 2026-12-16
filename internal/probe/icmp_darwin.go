package probe

import (
	"encoding/binary"
	"net/netip"
)

const icmpHeader = 8

// echoRequest writes an ICMP echo request of n bytes. The word after the
// header is seq's complement, so that every probe has the same checksum:
// routers that spread packets over several paths look at it, and would
// otherwise send each probe another way (as Paris traceroute found).
func echoRequest(v6 bool, id, seq uint16, n int) []byte {
	b := make([]byte, max(n, icmpHeader+8))
	if b[0] = 8; v6 {
		b[0] = 128 // the kernel writes the checksum
	}
	binary.BigEndian.PutUint16(b[4:], id)
	binary.BigEndian.PutUint16(b[6:], seq)
	binary.BigEndian.PutUint16(b[8:], ^seq)
	if !v6 {
		binary.BigEndian.PutUint16(b[2:], checksum(b))
	}
	return b
}

// checksum is the internet checksum (RFC 1071).
func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return ^uint16(s)
}

// parseICMP4 reads an IPv4 packet holding an ICMP message, and returns the
// ID and sequence number of the echo request it is about.
func parseICMP4(b []byte, dest netip.Addr) (a answer, id, seq uint16, ok bool) {
	b, _, ok = skipIP4(b)
	if !ok || len(b) < icmpHeader {
		return a, 0, 0, false
	}
	switch typ, code := b[0], int(b[1]); typ {
	case 0: // echo reply
		return answer{kind: arrived}, binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:]), true
	case 11:
		a.kind = exceeded
	case 3:
		a.kind, a.code = blocked, code
		if code == 4 { // "fragmentation needed and DF set" (RFC 1191)
			a.kind, a.mtu = tooBig, int(binary.BigEndian.Uint16(b[6:]))
		}
	default:
		return a, 0, 0, false
	}
	// The packet it is about is quoted: its IP header and 8 bytes or more.
	q, to, ok := skipIP4(b[icmpHeader:])
	if !ok || to != dest || len(q) < icmpHeader || q[0] != 8 {
		return a, 0, 0, false
	}
	return a, binary.BigEndian.Uint16(q[4:]), binary.BigEndian.Uint16(q[6:]), true
}

func skipIP4(b []byte) (rest []byte, dst netip.Addr, ok bool) {
	if len(b) < 20 || b[0]>>4 != 4 || b[9] != 1 {
		return nil, dst, false
	}
	n := int(b[0]&0x0f) * 4
	if n < 20 || len(b) < n {
		return nil, dst, false
	}
	return b[n:], netip.AddrFrom4([4]byte(b[16:20])), true
}

// parseICMP6 reads an ICMPv6 message, which comes without its IP header.
func parseICMP6(b []byte, dest netip.Addr) (a answer, id, seq uint16, ok bool) {
	if len(b) < icmpHeader {
		return a, 0, 0, false
	}
	switch typ, code := b[0], int(b[1]); typ {
	case 129:
		return answer{kind: arrived}, binary.BigEndian.Uint16(b[4:]), binary.BigEndian.Uint16(b[6:]), true
	case 3:
		a.kind = exceeded
	case 1:
		a.kind, a.code = blocked, code
	case 2:
		a.kind, a.mtu = tooBig, int(min(binary.BigEndian.Uint32(b[4:]), 65535))
	default:
		return a, 0, 0, false
	}
	q := b[icmpHeader:]
	if len(q) < 40+icmpHeader || q[0]>>4 != 6 || q[6] != 58 || netip.AddrFrom16([16]byte(q[24:40])) != dest.WithZone("") {
		return a, 0, 0, false
	}
	if q = q[40:]; q[0] != 128 {
		return a, 0, 0, false
	}
	return a, binary.BigEndian.Uint16(q[4:]), binary.BigEndian.Uint16(q[6:]), true
}
