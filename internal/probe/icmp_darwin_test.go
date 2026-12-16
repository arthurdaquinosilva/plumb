package probe

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"testing"
)

// quoted is the packet an ICMP error is about: an IPv4 header and an echo.
func quoted(dst netip.Addr, id, seq uint16) []byte {
	b := make([]byte, 20)
	b[0], b[9] = 0x45, 1
	copy(b[16:], dst.AsSlice())
	return append(b, echoRequest(false, id, seq, 16)...)
}

func TestParseICMP4(t *testing.T) {
	dst := netip.MustParseAddr("192.0.2.9")
	outer := quoted(netip.MustParseAddr("10.0.0.2"), 0, 0)[:20]
	msg := func(typ, code byte, rest []byte) []byte {
		b := append(slices.Clone(outer), typ, code, 0, 0, 0, 0, 0x05, 0x78)
		return append(b, rest...)
	}
	a, id, seq, ok := parseICMP4(msg(11, 0, quoted(dst, 7, 9)), dst)
	if !ok || a.kind != exceeded || id != 7 || seq != 9 {
		t.Errorf("exceeded: %+v %d %d %v", a, id, seq, ok)
	}
	if a, _, _, ok = parseICMP4(msg(3, 4, quoted(dst, 7, 9)), dst); !ok || a.kind != tooBig || a.mtu != 1400 {
		t.Errorf("too big: %+v %v", a, ok)
	}
	if a, _, _, ok = parseICMP4(msg(3, 13, quoted(dst, 7, 9)), dst); !ok || a.kind != blocked || a.code != 13 {
		t.Errorf("blocked: %+v %v", a, ok)
	}
	if _, _, _, ok = parseICMP4(msg(11, 0, quoted(netip.MustParseAddr("192.0.2.1"), 7, 9)), dst); ok {
		t.Error("an error about another destination was believed")
	}
}

// Every probe has the same checksum, so that routers which spread load by
// it send all the same way.
func TestEchoChecksumIsConstant(t *testing.T) {
	want := binary.BigEndian.Uint16(echoRequest(false, 5, 1, 0)[2:])
	for seq := range uint16(1000) {
		b := echoRequest(false, 5, seq, 0)
		if got := binary.BigEndian.Uint16(b[2:]); got != want {
			t.Fatalf("seq %d: %04x, not %04x", seq, got, want)
		}
		if checksum(b) != 0 {
			t.Fatalf("seq %d: the checksum is wrong", seq)
		}
	}
}

func FuzzParseICMP(f *testing.F) {
	d4, d6 := netip.MustParseAddr("192.0.2.9"), netip.MustParseAddr("2001:db8::9")
	f.Add(append(quoted(d4, 0, 0)[:20], 11, 0, 0, 0, 0, 0, 0, 0))
	f.Add([]byte{3, 0, 0, 0, 0, 0, 0, 0, 0x60})
	f.Fuzz(func(t *testing.T, b []byte) {
		parseICMP4(b, d4)
		parseICMP6(b, d6)
	})
}
