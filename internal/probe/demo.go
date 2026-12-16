package probe

import (
	"context"
	"hash/fnv"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/dns"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// Demo is a Source of made-up targets: one that is well, and others each
// broken in its own way. The tests, the screenshots and --demo use it. It
// sends nothing.
type Demo struct {
	Now   func() time.Time
	Quick bool // without pauses
}

// DemoTarget is one of the demo's targets.
type DemoTarget struct {
	Address, About string
}

// DemoTargets lists them.
var DemoTargets = []DemoTarget{
	{"shop.example", "everything works"},
	{"busy.example", "the server takes long to answer"},
	{"far.example", "the other side of the world"},
	{"lossy.example", "packets are lost on the way"},
	{"half.example", "IPv6 is broken, IPv4 works"},
	{"missing.example", "the name does not exist"},
	{"blocked.example", "a DNS blocker stands in the way"},
	{"stopped.example:8080", "nothing listens on the port"},
	{"firewall.example", "a firewall drops the connection"},
	{"expired.example", "the certificate ran out"},
	{"hotel.example", "a sign-in page answers instead"},
	{"tunnel.example", "large packets disappear on the way"},
	{"gateway.example", "a proxy answers, its server does not"},
	{"old.example", "only old TLS, behind a VPN"},
}

// demoHop is a router of the demo.
type demoHop struct {
	addr, name string
	ms         float64
	loss       float64 // of its answers
	also       string  // a second address, sharing the load
}

const demoV4, demoV6 = "203.0.113.40", "2001:db8:40::1"

func demoPath(v6 bool, ms float64) []demoHop {
	if v6 {
		return []demoHop{
			{"2001:db8:1::1", "router.home", 1.9, 0, ""},
			{"2001:db8:ffff::1", "bras1.isp.example", 5.2, 0, ""},
			{"", "", 0, 1, ""},
			{"2001:db8:ffff:8::2", "core2.lis.isp.example", 7.9, 0.4, ""},
			{"2001:db8:ee::11", "ae4.cr1.mad.transit.example", ms * .55, 0, "2001:db8:ee::12"},
			{"2001:db8:ee::31", "ae1.cr2.par.transit.example", ms*.9 + 14, 0, ""},
			{"2001:db8:40:f::1", "edge3.par.cdn.example", ms * .97, 0, ""},
			{demoV6, "", ms, 0, ""},
		}
	}
	return []demoHop{
		{"192.168.1.1", "router.home", 1.8, 0, ""},
		{"100.64.0.1", "", 5.1, 0, ""},
		{"", "", 0, 1, ""},
		{"198.51.100.9", "core2.lis.isp.example", 7.8, 0.4, ""},
		{"198.51.100.77", "ae4.cr1.mad.transit.example", ms * .55, 0, ""},
		{"198.51.100.130", "ae1.cr2.par.transit.example", ms * .95, 0, ""},
		{"203.0.113.1", "edge3.par.cdn.example", ms * .97, 0, ""},
		{demoV4, "", ms, 0, ""},
	}
}

func addrs(s ...string) (out []netip.Addr) {
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func msd(f float64) time.Duration { return time.Duration(f * float64(time.Millisecond)) }

// Report is the demo's report on t after a number of checks and of rounds
// of the path. The same arguments give the same report.
func (d *Demo) Report(t target.Target, check, rounds int) report.Report {
	now := time.Now()
	if d.Now != nil {
		now = d.Now()
	}
	h := fnv.New64a()
	h.Write([]byte(t.Host))
	rng := rand.New(rand.NewPCG(h.Sum64(), uint64(check)))
	wob := func(ms float64) time.Duration { return msd(ms * (0.95 + 0.12*rng.Float64())) } // a little different each time

	rtt, wait := 24.0, 61.0
	kind, _, _ := strings.Cut(t.Host, ".")
	if kind == "far" {
		rtt = 318
	}
	v4, v6 := netip.MustParseAddr(demoV4), netip.MustParseAddr(demoV6)
	r := report.Report{Target: t, Time: now, Check: check, Done: true}
	routes := []report.Route{
		{Dest: v6, Iface: "en0", Source: netip.MustParseAddr("2001:db8:1::5c"), Gateway: "fe80::1", Prefix: "default", MTU: 1500},
		{Dest: v4, Iface: "en0", Source: netip.MustParseAddr("192.168.1.23"), Gateway: "192.168.1.1", Prefix: "default", MTU: 1500},
	}
	r.Local = &report.Local{Routes: routes, Resolvers: []string{"192.168.1.1"}, Links: 1}

	// DNS: the zone of the target is under example, under the root.
	rec := func(typ uint16, ttl uint32, v string) dns.Record {
		a, _ := netip.ParseAddr(v)
		return dns.Record{Name: t.Host, Type: typ, TTL: ttl, Value: v, Addr: a}
	}
	ns := func(zone string, servers ...string) (out []dns.Record) {
		for _, s := range servers {
			out = append(out, dns.Record{Name: zone, Type: dns.TypeNS, TTL: 172800, Value: s})
		}
		return out
	}
	zone := t.Host
	if l := strings.Split(zone, "."); len(l) > 2 {
		zone = strings.Join(l[len(l)-2:], ".")
	}
	walk := []dns.Step{
		{Zone: ".", Server: "k.root-servers.net", Addr: netip.MustParseAddr("193.0.14.129"), Name: t.Host, Type: dns.TypeA, Time: wob(18), Result: dns.Referral, To: "example", TTL: 172800, Records: ns("example", "a.nic.example", "b.nic.example")},
		{Zone: "example", Server: "b.nic.example", Addr: netip.MustParseAddr("198.51.100.53"), Name: t.Host, Type: dns.TypeA, Time: wob(31), Result: dns.Referral, To: zone, TTL: 86400, Records: ns(zone, "ns1.dns-host.example", "ns2.dns-host.example")},
		{Zone: zone, Server: "ns1.dns-host.example", Addr: netip.MustParseAddr("198.51.100.201"), Name: t.Host, Type: dns.TypeA, Time: wob(26), Result: dns.Found, AA: true, TTL: 300, Records: []dns.Record{rec(dns.TypeA, 300, demoV4)}},
	}
	r.DNS = &report.DNS{Addrs: addrs(demoV6, demoV4), Time: wob(9), Walk: walk, Answers: []report.Answer{
		{Server: "192.168.1.1", Type: dns.TypeA, Records: []dns.Record{rec(dns.TypeA, uint32(300-check*30%300), demoV4)}, Time: wob(3)},
		{Server: "192.168.1.1", Type: dns.TypeAAAA, Records: []dns.Record{rec(dns.TypeAAAA, uint32(300-check*30%300), demoV6)}, Time: wob(3)},
		{Server: "192.168.1.1", Type: dns.TypeHTTPS, Records: []dns.Record{{Name: t.Host, Type: dns.TypeHTTPS, TTL: 300, Value: "1 . alpn=h3,h2", ALPN: []string{"h3", "h2"}}}, Time: wob(4)},
	}}
	if t.IP.IsValid() {
		r.DNS = &report.DNS{Literal: true, Addrs: []netip.Addr{t.IP}}
		v4, v6 = t.IP, t.IP
	}

	info := func(x time.Duration) *report.TCPInfo {
		return &report.TCPInfo{RTT: x, RTTVar: x / 2, MSS: 1428, Cwnd: 14280}
	}
	connected := func(a netip.Addr) report.Attempt {
		x := wob(rtt)
		return report.Attempt{Addr: netip.AddrPortFrom(a, t.Port), Outcome: report.Connected, Time: x, Info: info(x)}
	}
	r.TCP = &report.TCP{Attempts: []report.Attempt{connected(v6), connected(v4)}}
	if t.IP.IsValid() {
		r.TCP.Attempts = r.TCP.Attempts[:1]
	}
	useV6 := r.TCP.Attempts[0].Addr.Addr().Is6()

	cert := func(days float64) report.Cert {
		end := now.Add(time.Duration(days * 24 * float64(time.Hour)))
		return report.Cert{Subject: t.Host, Issuer: "Example CA E7 (Example Trust)", Names: []string{t.Host, "www." + t.Host},
			NotBefore: end.Add(-90 * 24 * time.Hour), NotAfter: end, Key: "ECDSA P-256", Signature: "ECDSA-SHA384"}
	}
	middle := report.Cert{Subject: "Example CA E7 (Example Trust)", Issuer: "Example Root X2 (Example Trust)", CA: true, Key: "ECDSA P-384", Signature: "SHA256-RSA",
		NotBefore: now.AddDate(-2, 0, 0), NotAfter: now.AddDate(3, 0, 0)}
	r.TLS = &report.TLS{ServerName: t.Host, Version: "TLS 1.3", Cipher: "TLS_AES_128_GCM_SHA256", Curve: "X25519MLKEM768", ALPN: "h2",
		Time: wob(rtt * 1.3), Chain: []report.Cert{cert(52), middle}, Trusted: "Example Root X2 (Example Trust)"}

	page := report.Exchange{URL: t.Scheme + "://" + t.Host + "/", Addr: r.TCP.Attempts[0].Addr.String(), Proto: "HTTP/2.0", Status: 200, Bytes: 48211,
		Headers: []report.Header{{Name: "Server", Value: "cdn"}, {Name: "Content-Type", Value: "text/html; charset=utf-8"}, {Name: "Via", Value: "1.1 edge3.par.cdn.example"},
			{Name: "Cache-Control", Value: "public, max-age=60"}, {Name: "Age", Value: "12"}, {Name: "X-Cache", Value: "HIT"}, {Name: "Alt-Svc", Value: `h3=":443"; ma=86400`}, {Name: "Strict-Transport-Security", Value: "max-age=31536000"}},
		Phases: report.Phases{DNS: r.DNS.Time, TCP: r.TCP.Attempts[0].Time, TLS: r.TLS.Time, Wait: wob(wait), Download: wob(19)}}
	if kind == "far" {
		page.Phases.Wait = wob(wait + rtt)
	}
	r.HTTP = &report.HTTP{Hops: []report.Exchange{page}}
	r.QUIC = &report.QUIC{Advertised: "the Alt-Svc header", Answered: true, Versions: []string{"v1", "v2"}, Time: wob(rtt)}
	r.MTU = &report.MTU{Link: 1500, Path: 1500, TestedBy: "ICMP echo"}
	if !t.TLS() {
		r.TLS, r.QUIC, r.HTTP.Hops[0].Phases.TLS, r.HTTP.Hops[0].Proto = nil, nil, 0, "HTTP/1.1"
	}
	if !t.HTTP() {
		r.HTTP, r.QUIC = nil, nil
	}
	hops := demoPath(useV6, rtt)
	if t.IP.IsValid() {
		hops[len(hops)-1].addr = t.IP.String()
	}
	reached := true

	stopAt := func(n int) { hops, reached = hops[:n], false }
	noTCP := func(o, why string, took float64) {
		for i := range r.TCP.Attempts {
			a := &r.TCP.Attempts[i]
			a.Outcome, a.Err, a.Info, a.Time = o, why, nil, msd(took)
		}
		r.TCP.Chosen, r.TLS, r.HTTP, r.QUIC = -1, nil, nil, nil
	}
	noName := func() { r.TCP, r.TLS, r.HTTP, r.QUIC, r.MTU, hops = nil, nil, nil, nil, nil, nil }
	untrusted := func(p, detail string) {
		if r.TLS != nil {
			r.TLS.Problem, r.TLS.Detail, r.TLS.Trusted = p, detail, ""
			r.HTTP, r.QUIC = nil, nil
		}
	}
	failTLS := func(f, err string) {
		if r.TLS != nil {
			r.TLS = &report.TLS{ServerName: t.Host, Failure: f, Err: err, Time: wob(rtt)}
			r.HTTP, r.QUIC = nil, nil
		}
	}

	switch kind {
	case "busy":
		if r.HTTP != nil {
			r.HTTP.Hops[0].Phases.Wait = wob(2400)
			r.HTTP.Hops[0].Headers = r.HTTP.Hops[0].Headers[:2]
		}
	case "lossy":
		for i := range hops {
			if i >= 4 {
				hops[i].loss = 0.14 + 0.02*float64(i-4)
			}
		}
	case "half":
		a := &r.TCP.Attempts[0]
		if len(r.TCP.Attempts) > 1 {
			a.Outcome, a.Err, a.Info, a.Time = report.TimedOut, "no answer in time", nil, 5*time.Second
			r.TCP.Chosen, hops = 1, demoPath(false, rtt)
		}
	case "missing":
		r.DNS.Addrs, r.DNS.Failure, r.DNS.Err = nil, "notfound", "no such host"
		for i := range r.DNS.Answers {
			r.DNS.Answers[i].Rcode, r.DNS.Answers[i].Records = dns.NXDomain, nil
		}
		r.DNS.Walk = walk[:2:2]
		r.DNS.Walk[1].Result, r.DNS.Walk[1].To, r.DNS.Walk[1].Records, r.DNS.Walk[1].AA, r.DNS.Walk[1].TTL = dns.NoName, "", nil, true, 900
		noName()
	case "blocked":
		zero := addrs("0.0.0.0")
		r.DNS.Addrs, r.DNS.Answers = zero, r.DNS.Answers[:1]
		r.DNS.Answers[0].Records = []dns.Record{rec(dns.TypeA, 10, "0.0.0.0")}
		r.TCP.Attempts = r.TCP.Attempts[:1]
		r.TCP.Attempts[0].Addr = netip.AddrPortFrom(zero[0], t.Port)
		noTCP(report.Refused, "connection refused", 0.2)
		r.Local.Routes = []report.Route{{Dest: zero[0], Iface: "lo0", Source: addrs("127.0.0.1")[0], MTU: 16384}}
		hops, reached, r.MTU = nil, false, &report.MTU{Link: 16384, Unknown: "the target does not answer these probes"}
	case "stopped":
		noTCP(report.Refused, "connection refused", rtt)
	case "firewall":
		noTCP(report.TimedOut, "no answer in time", 5000)
	case "expired":
		if r.TLS != nil {
			r.TLS.Chain[0] = cert(-3.2)
		}
		untrusted(report.CertExpired, "certificate has expired or is not yet valid")
	case "hotel":
		portal := addrs("10.10.0.1")
		r.DNS.Addrs, r.DNS.Answers = portal, r.DNS.Answers[:1]
		r.DNS.Answers[0].Records = []dns.Record{rec(dns.TypeA, 5, "10.10.0.1")}
		r.Local = &report.Local{Links: 1, Resolvers: []string{"10.10.0.1"}, Routes: []report.Route{{Dest: portal[0], Iface: "en0", Source: addrs("10.10.3.77")[0], Prefix: "10.10.0.0/16", MTU: 1500}}}
		rtt = 4
		r.TCP.Attempts = []report.Attempt{connected(portal[0])}
		hops = []demoHop{{"10.10.0.1", "login.hotel-wifi.example", 4, 0, ""}}
		if r.TLS != nil {
			c := cert(200)
			c.Subject, c.Names = "login.hotel-wifi.example", []string{"login.hotel-wifi.example"}
			r.TLS.Chain[0] = c
		}
		untrusted(report.CertWrongName, "certificate is valid for login.hotel-wifi.example, not "+t.Host)
	case "tunnel":
		failTLS("timeout", "no answer in time")
		r.MTU = &report.MTU{Link: 1500, Path: 1412, TooBig: 1420, TestedBy: "ICMP echo"}
	case "gateway":
		if r.HTTP != nil {
			to := r.HTTP.Hops[0]
			to.URL, to.Status, to.Bytes = t.Scheme+"://www."+t.Host+"/", 502, 154
			to.Headers = []report.Header{{Name: "Server", Value: "nginx"}, {Name: "Content-Type", Value: "text/html"}}
			to.Phases.DNS = 0
			first := r.HTTP.Hops[0]
			first.Status, first.Bytes, first.Phases.Download = 301, 0, 0
			first.Headers = []report.Header{{Name: "Server", Value: "nginx"}, {Name: "Location", Value: to.URL}}
			r.HTTP.Hops, r.QUIC = []report.Exchange{first, to}, nil
		}
	case "old":
		failTLS("alert", "protocol version not supported")
		if r.TLS != nil {
			r.TLS.OnlyOld = "TLS 1.0"
		}
		for i := range r.Local.Routes {
			r.Local.Routes[i].Iface, r.Local.Routes[i].Tunnel, r.Local.Routes[i].MTU = "utun4", true, 1380
		}
		r.Local.Tunnels = []string{"utun4"}
		stopAt(5)
	}
	if hops != nil || kind == "blocked" {
		r.Path = demoTrace(hops, reached, rounds, rand.New(rand.NewPCG(h.Sum64(), 7)))
		r.Path.Dest = netip.Addr{}
		if reached {
			r.Path.Dest = netip.MustParseAddr(hops[len(hops)-1].addr)
		} else if c := r.TCP; c != nil {
			r.Path.Dest = c.Attempts[max(c.Chosen, 0)].Addr.Addr()
		}
	}
	return r
}

func demoTrace(hops []demoHop, reached bool, rounds int, rng *rand.Rand) *report.Path {
	p := &report.Path{Method: "ICMP echo", Rounds: rounds, Reached: reached, Hops: make([]report.Hop, len(hops))}
	for n := range rounds {
		burst := 0.0
		if n%17 > 14 { // now and then the line is busy
			burst = 6 * rng.Float64()
		}
		lost := rng.Float64() // one draw for the round: loss on the way hits all behind it
		for i, h := range hops {
			a := answer{kind: exceeded, rtt: msd(h.ms*(0.97+0.1*rng.Float64()) + burst + 0.4*rng.Float64())}
			own := rng.Float64()
			switch {
			case h.addr == "", h.loss > 0.3 && own < h.loss, h.loss <= 0.3 && lost < h.loss:
				a.kind = silent
			case h.also != "" && own < 0.5:
				a.from = netip.MustParseAddr(h.also)
			default:
				a.from = netip.MustParseAddr(h.addr)
			}
			record(&p.Hops[i], a)
		}
	}
	for i := range p.Hops {
		for j := range p.Hops[i].Addrs {
			p.Hops[i].Addrs[j].Name = hops[i].name
		}
	}
	return p
}

// Once implements Source.
func (d *Demo) Once(_ context.Context, t target.Target) report.Report { return d.Report(t, 1, 12) }

// Watch implements Source: layers appear one after the other, as live.
func (d *Demo) Watch(ctx context.Context, t target.Target, again <-chan struct{}, emit func(report.Report)) {
	wait := func(x time.Duration) bool {
		if d.Quick {
			x = 0
		}
		return pause(ctx, x)
	}
	first := d.Report(t, 1, 1)
	first.Done = false
	for n := range 7 {
		r := first
		hide := []func(){func() { r.DNS = nil }, func() { r.TCP = nil }, func() { r.Path = nil }, func() { r.TLS = nil }, func() { r.HTTP = nil }, func() { r.QUIC, r.MTU = nil, nil }}
		for i, f := range hide {
			if i >= n {
				f()
			}
		}
		if !wait(180 * time.Millisecond) {
			return
		}
		emit(r)
	}
	for check, rounds := 1, 2; ; rounds++ {
		emit(d.Report(t, check, rounds))
		timer := time.NewTimer(RoundEvery)
		select {
		case <-ctx.Done():
			return
		case <-again:
			check++
		case <-timer.C:
			if rounds%15 == 0 {
				check++
			}
		}
		timer.Stop()
	}
}

// Load implements Source with a line whose router queues too much.
func (d *Demo) Load(ctx context.Context, t target.Target, emit func(report.Load)) {
	l := report.Load{Running: true, Idle: msd(24.6)}
	for i := range 32 {
		l.Took, l.Bytes = time.Duration(i+1)*312*time.Millisecond, int64(i+1)*2_900_000
		l.Samples = append(slices.Clip(l.Samples), msd(24+min(float64(i)*22, 180)+float64(i*37%23)))
		l.Loaded = median(l.Samples)
		if i == 31 {
			l.Running = false
		}
		emit(l)
		if !d.Quick && !pause(ctx, 312*time.Millisecond) {
			return
		}
	}
}
