package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/dns"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// systemLookup asks what every program on this machine asks: the C
// library's resolver on macOS, and on Linux Go's own reading of
// /etc/resolv.conf, /etc/hosts and /etc/nsswitch.conf.
func (l *Live) systemLookup(ctx context.Context, name string) ([]netip.Addr, error) {
	if l.lookup != nil {
		return l.lookup(ctx, name)
	}
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	for i, a := range addrs {
		addrs[i] = a.Unmap()
	}
	return addrs, err
}

func (l *Live) lookupName(ctx context.Context, t target.Target) *report.DNS {
	if t.IP.IsValid() {
		return &report.DNS{Literal: true, Addrs: []netip.Addr{t.IP}}
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	d := &report.DNS{}
	start := time.Now()
	addrs, err := l.systemLookup(ctx, t.Host)
	d.Addrs, d.Time = addrs, time.Since(start)
	if err != nil {
		var de *net.DNSError
		d.Failure, d.Err = "error", cause(err)
		if errors.As(err, &de) {
			d.Err = de.Err
			switch {
			case de.IsNotFound:
				d.Failure = "notfound" // the name, or only its addresses: the direct question tells
			case de.IsTimeout:
				d.Failure = "timeout"
			}
		}
		if ctx.Err() != nil {
			d.Failure = "timeout"
		}
	}
	l.trace("lookup "+t.Host, start, d.Err)
	return d
}

// askDirectly puts the question to the configured resolver itself, for what
// the system does not say: TTLs, aliases, and the difference between a name
// that does not exist (NXDOMAIN) and one without addresses (NODATA).
func (l *Live) askDirectly(ctx context.Context, t target.Target) []report.Answer {
	type question struct {
		server string
		addr   netip.AddrPort
		doh    bool
		typ    uint16
	}
	var qs []question
	types := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS}
	servers := l.resolver
	if servers == nil {
		servers = resolvers()
	}
	if len(servers) > 0 {
		for _, typ := range types {
			qs = append(qs, question{servers[0].Addr().String(), servers[0], false, typ})
		}
	}
	if l.DoH != "" {
		for _, typ := range types[:2] {
			qs = append(qs, question{l.DoH, netip.AddrPort{}, true, typ})
		}
	}
	answers := make([]report.Answer, len(qs))
	var wg sync.WaitGroup
	for i, q := range qs {
		wg.Go(func() {
			a := report.Answer{Server: q.server, DoH: q.doh, Type: q.typ}
			start := time.Now()
			var r dns.Reply
			var err error
			if q.doh {
				r, err = dns.ExchangeHTTPS(ctx, l.DoH, t.Host, q.typ)
			} else if r, err = dns.Exchange(ctx, q.addr, t.Host, q.typ, true); err != nil && ctx.Err() == nil {
				r, err = dns.Exchange(ctx, q.addr, t.Host, q.typ, true) // UDP loses packets
			}
			if a.Time = r.Time; err != nil {
				a.Time, a.Err = time.Since(start), cause(err)
			} else {
				a.Rcode, a.Records = r.Rcode, r.Answer
			}
			answers[i] = a
			l.trace("dns "+q.server+" "+dns.TypeName(q.typ), start, a.Err)
		})
	}
	wg.Wait()
	return answers
}

// walk follows the delegations from the root to who holds the name.
func (l *Live) walk(ctx context.Context, t target.Target, addrs []netip.Addr) (steps []dns.Step, skipped string) {
	if dns.Local(t.Host) {
		return nil, "the name is private by its form: the root servers do not know it, and need not hear of it"
	}
	typ := dns.TypeA
	if len(addrs) > 0 && !hasFamily(addrs, true) {
		typ = dns.TypeAAAA
	}
	w := l.walker
	if w == nil {
		w = dns.NewWalker(l.systemLookup)
	}
	ctx, cancel := context.WithTimeout(ctx, walkTimeout)
	defer cancel()
	start := time.Now()
	steps = w.Walk(ctx, t.Host, typ)
	l.trace("walk "+t.Host, start, "")
	return steps, ""
}

func hasFamily(addrs []netip.Addr, v4 bool) bool {
	for _, a := range addrs {
		if a.Is4() == v4 {
			return true
		}
	}
	return false
}
