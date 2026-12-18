package probe

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/dns"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// Live measures from this machine.
type Live struct {
	Interval  time.Duration // between checks; DefaultInterval when 0
	UserAgent string
	NoPath    bool   // send no traceroute and path MTU probes
	Only      int    // 4 or 6: use only that kind of address (-4, -6); 0 both
	DoH       string // also ask this DNS over HTTPS server
	// Trace, when set, is told of each step and how long it took.
	Trace func(what string, took time.Duration, detail string)

	// For tests, which never leave this machine.
	roots    *x509.CertPool // instead of the system's
	resolver []netip.AddrPort
	lookup   func(ctx context.Context, name string) ([]netip.Addr, error)
	walker   *dns.Walker
	timeout  time.Duration // instead of connectTimeout and handshakeTimeout
}

func (l *Live) wait(d time.Duration) time.Duration {
	if l.timeout > 0 {
		return l.timeout
	}
	return d
}

func (l *Live) trace(what string, start time.Time, detail string) {
	if l.Trace != nil {
		l.Trace(what, time.Since(start), detail)
	}
}

// board holds the newest report, and hands out a copy at each change.
type board struct {
	mu   sync.Mutex
	r    report.Report
	emit func(report.Report)
	ctx  context.Context

	walked time.Time // when the last walk from the root began
}

// update changes the report. f replaces layers; it must not edit what they
// point to.
func (b *board) update(f func(r *report.Report)) {
	b.mu.Lock()
	defer b.mu.Unlock()
	f(&b.r)
	b.r.Time = time.Now()
	if b.emit != nil && b.ctx.Err() == nil {
		b.emit(b.r)
	}
}

func (b *board) get() report.Report {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.r
}

// Watch implements Source.
func (l *Live) Watch(ctx context.Context, t target.Target, again <-chan struct{}, emit func(report.Report)) {
	every := l.Interval
	if every == 0 {
		every = DefaultInterval
	}
	b := &board{r: report.Report{Target: t, Only: l.Only}, emit: emit, ctx: ctx}
	var tracer sync.WaitGroup
	defer tracer.Wait()
	var dest netip.Addr // of the path being traced
	stop := func() {}
	defer func() { stop() }()
	fresh := true
	for {
		l.check(ctx, b, fresh, func(a netip.Addr) {
			if l.NoPath || a == dest {
				return
			}
			stop()
			tracer.Wait()
			var tctx context.Context
			tctx, stop = context.WithCancel(ctx)
			dest = a
			tracer.Go(func() { l.follow(tctx, b, a, 0) })
		})
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
			fresh = false
		case <-again:
			fresh = true
		}
	}
}

// Once implements Source.
func (l *Live) Once(ctx context.Context, t target.Target) report.Report {
	b := &board{r: report.Report{Target: t, Only: l.Only}, ctx: ctx}
	var tracer sync.WaitGroup
	l.check(ctx, b, true, func(a netip.Addr) {
		if !l.NoPath {
			tracer.Go(func() { l.follow(ctx, b, a, onceRounds) })
		}
	})
	tracer.Wait()
	return b.get()
}

// check measures every layer once, from the bottom up. trace is told the
// address whose path to follow as soon as it is known, so that a silent
// path never holds up the rest. fresh repeats what is otherwise kept for a
// while.
func (l *Live) check(ctx context.Context, b *board, fresh bool, trace func(netip.Addr)) {
	t := b.get().Target
	b.update(func(r *report.Report) { r.Check, r.Done = r.Check+1, false })
	defer b.update(func(r *report.Report) { r.Done = ctx.Err() == nil })

	local := l.local(t, nil)
	b.update(func(r *report.Report) {
		if r.Local == nil {
			r.Local = local
		}
	})

	found := l.lookupName(ctx, t)
	b.update(func(r *report.Report) {
		if r.DNS != nil { // keep what the slower questions said last time
			found.Answers, found.Walk, found.WalkSkipped = r.DNS.Answers, r.DNS.Walk, r.DNS.WalkSkipped
		}
		r.DNS = found
	})
	// These explain the answer; nothing above waits for them.
	var asking, walking sync.WaitGroup
	defer func() { asking.Wait(); walking.Wait() }()
	if !found.Literal {
		add := func(f func(*report.DNS)) {
			b.update(func(r *report.Report) {
				d := *r.DNS
				f(&d)
				r.DNS = &d
			})
		}
		asking.Go(func() {
			a := l.askDirectly(ctx, t)
			add(func(d *report.DNS) { d.Answers = a })
		})
		if fresh || time.Since(b.walked) > walkEvery {
			b.walked = time.Now()
			walking.Go(func() {
				steps, skipped := l.walk(ctx, t, found.Addrs)
				add(func(d *report.DNS) { d.Walk, d.WalkSkipped = steps, skipped })
			})
		}
	}
	use := Only(found.Addrs, l.Only)
	if len(use) == 0 { // no address at all, or none of the kind asked for
		b.update(func(r *report.Report) {
			r.Local = local
			r.TCP, r.TLS, r.HTTP, r.QUIC, r.Path, r.MTU = nil, nil, nil, nil, nil, nil
		})
		return
	}

	addrs, more := pick(use)
	local = l.local(t, addrs)
	b.update(func(r *report.Report) { r.Local = local })

	tcp := l.connectAll(ctx, addrs, t.Port)
	tcp.More = more
	to := addrs[0]
	if tcp.Chosen >= 0 {
		to = tcp.Attempts[tcp.Chosen].Addr.Addr()
	} else if i := slices.IndexFunc(tcp.Attempts, func(a report.Attempt) bool { return a.Outcome != report.NoRoute }); i >= 0 {
		to = tcp.Attempts[i].Addr.Addr()
	}
	b.update(func(r *report.Report) {
		r.TCP = tcp
		if tcp.Chosen < 0 {
			r.TLS, r.HTTP, r.QUIC = nil, nil, nil
		}
	})
	trace(to)
	if tcp.Chosen < 0 || ctx.Err() != nil {
		return
	}
	if t.TLS() {
		tls := l.handshake(ctx, t, netip.AddrPortFrom(to, t.Port))
		b.update(func(r *report.Report) {
			r.TLS = tls
			if tls.Failure != "" || tls.Problem != "" {
				r.HTTP, r.QUIC = nil, nil
			}
		})
		if tls.Failure != "" || tls.Problem != "" {
			return // no request over a connection that did not verify
		}
	}
	if !t.HTTP() || ctx.Err() != nil {
		return
	}
	h := l.request(ctx, t, to, found.Time)
	b.update(func(r *report.Report) { r.HTTP = h })
	if t.Scheme == "https" && len(h.Hops) > 0 {
		asking.Wait() // the HTTPS record may announce HTTP/3
		q := l.quic(ctx, netip.AddrPortFrom(to, t.Port), h.Hops[0], b.get().DNS)
		b.update(func(r *report.Report) { r.QUIC = q })
	}
}

// Only keeps the addresses of family 4 or 6, in their order; 0 keeps all.
func Only(addrs []netip.Addr, family int) []netip.Addr {
	if family == 0 {
		return addrs
	}
	var out []netip.Addr
	for _, a := range addrs {
		if a.Is4() == (family == 4) {
			out = append(out, a)
		}
	}
	return out
}

// pick chooses the addresses to try: the first few of each family, in the
// order the system gave them.
func pick(addrs []netip.Addr) (out []netip.Addr, more int) {
	n4, n6 := 0, 0
	for _, a := range addrs {
		n := &n4
		if a.Is6() {
			n = &n6
		}
		if *n++; *n <= maxPerFamily {
			out = append(out, a)
		} else {
			more++
		}
	}
	return out, more
}

// connectAll connects to every address at the same time, and chooses the
// one a browser would: the first that the system prefers of those that
// connected, unless another was much faster (RFC 8305, "happy eyeballs").
func (l *Live) connectAll(ctx context.Context, addrs []netip.Addr, port uint16) *report.TCP {
	t := &report.TCP{Attempts: make([]report.Attempt, len(addrs)), Chosen: -1}
	var wg sync.WaitGroup
	for i, a := range addrs {
		wg.Go(func() { t.Attempts[i] = l.connect(ctx, netip.AddrPortFrom(a, port)) })
	}
	wg.Wait()
	const headStart = 250 * time.Millisecond
	for i, a := range t.Attempts {
		if a.Outcome != report.Connected {
			continue
		}
		if t.Chosen < 0 || a.Time+headStart*time.Duration(i-t.Chosen) < t.Attempts[t.Chosen].Time {
			t.Chosen = i
		}
	}
	return t
}

func (l *Live) connect(ctx context.Context, to netip.AddrPort) report.Attempt {
	ctx, cancel := context.WithTimeout(ctx, l.wait(connectTimeout))
	defer cancel()
	a := report.Attempt{Addr: to}
	start := time.Now()
	c, err := (&net.Dialer{}).DialContext(ctx, "tcp", to.String())
	a.Time = time.Since(start)
	if err != nil {
		a.Outcome, a.Err = outcome(err), cause(err)
		if a.Outcome == report.NoRoute && routeTo(to.Addr()).Err == "" {
			a.Outcome = report.Unreachable // it is a router that has no route, not this machine
		}
	} else {
		a.Outcome = report.Connected
		a.Info = tcpInfo(c)
		c.Close()
	}
	l.trace("tcp "+to.String(), start, a.Outcome+" "+a.Err)
	return a
}
