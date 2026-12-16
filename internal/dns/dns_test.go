package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// build packs a message with another implementation, so the parser is not
// tested against its own idea of the format.
func build(t testing.TB, m dnsmessage.Message) []byte {
	t.Helper()
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func hdr(name string, ttl uint32) dnsmessage.ResourceHeader {
	return dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET, TTL: ttl}
}

func sample(t testing.TB) []byte {
	return build(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 7, Response: true, Authoritative: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName("www.Example.com."), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Answers: []dnsmessage.Resource{
			{Header: hdr("www.example.com.", 300), Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName("edge.example.net.")}},
			{Header: hdr("edge.example.net.", 60), Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 7}}},
			{Header: hdr("edge.example.net.", 60), Body: &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr("2001:db8::7").As16()}},
			{Header: hdr("example.com.", 60), Body: &dnsmessage.MXResource{Pref: 10, MX: dnsmessage.MustNewName("mail.example.com.")}},
			{Header: hdr("example.com.", 60), Body: &dnsmessage.TXTResource{TXT: []string{"v=spf1 ", "-all"}}},
		},
		Authorities: []dnsmessage.Resource{
			{Header: hdr("example.com.", 900), Body: &dnsmessage.SOAResource{NS: dnsmessage.MustNewName("ns1.example.com."), MBox: dnsmessage.MustNewName("root.example.com."), Serial: 5, MinTTL: 300}},
			{Header: hdr("example.com.", 900), Body: &dnsmessage.NSResource{NS: dnsmessage.MustNewName("ns1.example.com.")}},
		},
	})
}

func TestParse(t *testing.T) {
	m, err := Parse(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != 7 || !m.Response || !m.Authoritative || !m.RecursionAv || m.Questions[0].Name != "www.example.com" {
		t.Errorf("header: %+v", m)
	}
	var got []string
	for _, r := range slices.Concat(m.Answer, m.Authority) {
		got = append(got, r.Name+" "+TypeName(r.Type)+" "+r.Value)
	}
	want := []string{
		"www.example.com CNAME edge.example.net", "edge.example.net A 192.0.2.7", "edge.example.net AAAA 2001:db8::7",
		"example.com MX 10 mail.example.com", `example.com TXT "v=spf1 -all"`,
		"example.com SOA ns1.example.com root.example.com 5, negative TTL 300", "example.com NS ns1.example.com",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if end, rs := m.Final("WWW.example.com.", TypeA); end != "edge.example.net" || len(rs) != 1 {
		t.Errorf("Final = %q, %v", end, rs)
	}
}

func TestQueryReadsBack(t *testing.T) {
	q, err := Query(99, "www.example.com", TypeHTTPS, true)
	if err != nil {
		t.Fatal(err)
	}
	var m dnsmessage.Message
	if err := m.Unpack(q); err != nil {
		t.Fatal(err)
	}
	if m.ID != 99 || !m.RecursionDesired || m.Questions[0].Name.String() != "www.example.com." || uint16(m.Questions[0].Type) != TypeHTTPS || len(m.Additionals) != 1 {
		t.Errorf("%+v", m)
	}
	for _, bad := range []string{"a..b", strings.Repeat("a", 64), strings.Repeat("abc.", 70)} {
		if _, err := Query(1, bad, TypeA, true); err == nil {
			t.Errorf("Query(%q) worked", bad)
		}
	}
}

func TestHTTPSRecord(t *testing.T) {
	b := []byte{0, 1, 0x80, 0, 0, 0, 0, 1, 0, 0, 0, 0}
	rdata := []byte{0, 1, 0, 0, 1, 0, 6, 2, 'h', '3', 2, 'h', '2', 0, 4, 0, 4, 192, 0, 2, 1}
	b = append(b, 0, 0, 65, 0, 1, 0, 0, 0, 60, 0, byte(len(rdata)))
	m, err := Parse(append(b, rdata...))
	if err != nil {
		t.Fatal(err)
	}
	if r := m.Answer[0]; !slices.Equal(r.ALPN, []string{"h3", "h2"}) || r.Value != "1 . alpn=h3,h2" {
		t.Errorf("%+v", r)
	}
}

// Names that point at themselves, at each other or forward must end.
func TestCompressionLoops(t *testing.T) {
	head := []byte{0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, name := range [][]byte{{0xc0, 12}, {0xc0, 14, 0xc0, 12}, {1, 'a', 0xc0, 12}, {0xc0, 200}, {0xc0}, {63}, {0x80, 0}} {
		if _, err := Parse(append(slices.Clone(head), append(name, 0, 1, 0, 1)...)); err == nil {
			t.Errorf("% x was read", name)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add(sample(f))
	q, _ := Query(1, "example.com", TypeA, true)
	f.Add(q)
	f.Add([]byte{0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := Parse(b)
		if err != nil {
			return
		}
		for _, r := range slices.Concat(m.Answer, m.Authority, m.Additional) {
			if len(r.Name) > 1100 || r.Name == "" { // 253 bytes, each at most \ddd
				t.Fatalf("a name of %d bytes", len(r.Name))
			}
			m.Final(r.Name, TypeA)
		}
	})
}

// serve answers DNS queries on a local port, over UDP and TCP, with what
// answer makes of each; nil stays silent.
func serve(t *testing.T, answer func(q dnsmessage.Message, tcp bool) *dnsmessage.Message) netip.AddrPort {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().(*net.TCPAddr).AddrPort()
	pc, err := net.ListenPacket("udp", addr.String())
	if err != nil {
		t.Skip("the UDP port is taken:", err)
	}
	t.Cleanup(func() { l.Close(); pc.Close() })
	handle := func(b []byte, tcp bool) []byte {
		var q dnsmessage.Message
		if q.Unpack(b) != nil {
			return nil
		}
		a := answer(q, tcp)
		if a == nil {
			return nil
		}
		out, _ := a.Pack()
		return out
	}
	go func() {
		b := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if a := handle(b[:n], false); a != nil {
				pc.WriteTo(a, from)
			}
		}
	}()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			var size [2]byte
			io.ReadFull(c, size[:])
			b := make([]byte, binary.BigEndian.Uint16(size[:]))
			io.ReadFull(c, b)
			if a := handle(b, true); a != nil {
				c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(a))), a...))
			}
			c.Close()
		}
	}()
	return addr
}

func reply(q dnsmessage.Message) *dnsmessage.Message {
	return &dnsmessage.Message{Header: dnsmessage.Header{ID: q.ID, Response: true}, Questions: q.Questions}
}

func TestExchange(t *testing.T) {
	addr := serve(t, func(q dnsmessage.Message, tcp bool) *dnsmessage.Message {
		m := reply(q)
		if !tcp {
			m.Truncated = true
			return m
		}
		m.Answers = []dnsmessage.Resource{{Header: hdr("big.example.", 5), Body: &dnsmessage.AResource{A: [4]byte{192, 0, 2, 1}}}}
		return m
	})
	r, err := Exchange(context.Background(), addr, "big.example", TypeA, true)
	if err != nil || !r.TCP || len(r.Answer) != 1 {
		t.Fatalf("%+v, %v", r, err)
	}
}

func TestExchangeSilence(t *testing.T) {
	addr := serve(t, func(q dnsmessage.Message, _ bool) *dnsmessage.Message { return nil })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := Exchange(ctx, addr, "x.example", TypeA, true); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("err = %v", err)
	}
}

// An answer with another ID or question is not ours, and is not believed.
func TestExchangeIgnoresOthers(t *testing.T) {
	addr := serve(t, func(q dnsmessage.Message, _ bool) *dnsmessage.Message {
		m := reply(q)
		m.ID++
		return m
	})
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if r, err := Exchange(ctx, addr, "x.example", TypeA, true); err == nil {
		t.Errorf("believed %+v", r)
	}
}

// world is a made-up DNS: what each server answers for each name.
type world map[string]func(name string, typ uint16) (*Message, error)

func (w world) walker() *Walker {
	return &Walker{
		Roots: []Server{{"root", netip.MustParseAddr("198.51.100.1")}},
		Ask: func(_ context.Context, s netip.Addr, name string, typ uint16) (Reply, error) {
			f := w[s.String()]
			if f == nil {
				return Reply{}, context.DeadlineExceeded
			}
			m, err := f(name, typ)
			return Reply{Message: m, Time: time.Millisecond}, err
		},
		Lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
			if name == "ns.elsewhere.example" {
				return []netip.Addr{netip.MustParseAddr("198.51.100.9")}, nil
			}
			return nil, errors.New("no such host")
		},
		Allow: func(a netip.Addr) bool { return a.String() != "127.0.0.1" },
	}
}

func refer(zone, ns, glue string) func(string, uint16) (*Message, error) {
	return func(string, uint16) (*Message, error) {
		m := &Message{Authority: []Record{{Name: zone, Type: TypeNS, TTL: 172800, Value: ns}}}
		if glue != "" {
			m.Additional = []Record{{Name: ns, Type: TypeA, Addr: netip.MustParseAddr(glue)}}
		}
		return m, nil
	}
}

func results(steps []Step) (out []string) {
	for _, s := range steps {
		out = append(out, s.Zone+":"+string(s.Result))
	}
	return out
}

func TestWalk(t *testing.T) {
	a := func(name string) []Record {
		return []Record{{Name: name, Type: TypeA, TTL: 60, Value: "192.0.2.1", Addr: netip.MustParseAddr("192.0.2.1")}}
	}
	soa := []Record{{Name: "shop.example", Type: TypeSOA, TTL: 300}}
	holder := func(m *Message) func(string, uint16) (*Message, error) {
		return func(string, uint16) (*Message, error) { return m, nil }
	}
	root, tld := refer("example", "ns.example", "198.51.100.2"), refer("shop.example", "ns.shop.example", "198.51.100.3")
	for name, c := range map[string]struct {
		w    world
		want []string
	}{
		"found":    {world{"198.51.100.1": root, "198.51.100.2": tld, "198.51.100.3": holder(&Message{Authoritative: true, Answer: a("www.shop.example")})}, []string{".:referral", "example:referral", "shop.example:found"}},
		"nxdomain": {world{"198.51.100.1": root, "198.51.100.2": holder(&Message{Rcode: NXDomain, Authority: soa})}, []string{".:referral", "example:nxdomain"}},
		"nodata":   {world{"198.51.100.1": root, "198.51.100.2": tld, "198.51.100.3": holder(&Message{Authoritative: true, Authority: soa})}, []string{".:referral", "example:referral", "shop.example:nodata"}},
		"silent":   {world{"198.51.100.1": root}, []string{".:referral", "example:silent"}},
		"refused":  {world{"198.51.100.1": root, "198.51.100.2": holder(&Message{Rcode: Refused})}, []string{".:referral", "example:failed"}},
		"lame":     {world{"198.51.100.1": root, "198.51.100.2": holder(&Message{})}, []string{".:referral", "example:lame"}},
		"no glue":  {world{"198.51.100.1": root, "198.51.100.2": refer("shop.example", "ns.elsewhere.example", ""), "198.51.100.9": holder(&Message{Answer: a("www.shop.example")})}, []string{".:referral", "example:referral", "shop.example:found"}},
		// A referral up, or sideways, is not followed; nor is a server on this machine.
		"upward": {world{"198.51.100.1": root, "198.51.100.2": refer(".", "root", "198.51.100.1")}, []string{".:referral", "example:lame"}},
		"inside": {world{"198.51.100.1": refer("example", "ns.example", "127.0.0.1")}, []string{".:referral"}},
		"aliases": {world{"198.51.100.1": func(n string, _ uint16) (*Message, error) {
			return &Message{Answer: []Record{{Name: n, Type: TypeCNAME, Value: "x" + n}}}, nil
		}}, slices.Repeat([]string{".:alias"}, maxAliases+1)},
	} {
		if got := results(c.w.walker().Walk(context.Background(), "www.shop.example", TypeA)); !slices.Equal(got, c.want) {
			t.Errorf("%s: got %q, want %q", name, got, c.want)
		}
	}
}

func TestPublicAndLocal(t *testing.T) {
	for a, want := range map[string]bool{"1.1.1.1": true, "10.0.0.1": false, "127.0.0.1": false, "100.100.1.1": false, "169.254.1.1": false, "fe80::1": false, "fd00::1": false, "2606:4700::1": true, "::ffff:10.0.0.1": false} {
		if Public(netip.MustParseAddr(a)) != want {
			t.Errorf("Public(%s) = %v", a, !want)
		}
	}
	for n, want := range map[string]bool{"printer": true, "nas.local": true, "example.com": false, "api.corp": true, "local.example": false} {
		if Local(n) != want {
			t.Errorf("Local(%s) = %v", n, !want)
		}
	}
}
