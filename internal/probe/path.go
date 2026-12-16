package probe

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/report"
)

// At first the path's length is not known, so distances are tried in
// groups, until the target answers or nothing has for a whole group.
const group = 8

// path is a traceroute under way.
type path struct {
	p    pinger
	rep  report.Path
	end  int // the target's distance, or of a router that blocks; 0 is unknown
	mu   sync.Mutex
	name map[netip.Addr]string // "" while it is looked up
	wg   sync.WaitGroup
}

// follow probes every hop on the way to dest, again and again: rounds
// times, or until ctx ends when rounds is 0.
func (l *Live) follow(ctx context.Context, b *board, dest netip.Addr, rounds int) {
	pg, err := newPinger(dest, false)
	if err != nil {
		b.update(func(r *report.Report) { r.Path = &report.Path{Dest: dest, Err: cause(err)} })
		return
	}
	defer pg.close()
	t := &path{p: pg, rep: report.Path{Dest: dest, Method: pg.method()}, name: map[netip.Addr]string{}}
	defer t.wg.Wait()
	publish := func() {
		if ctx.Err() != nil {
			return
		}
		rep := t.copy()
		b.update(func(r *report.Report) { r.Path = &rep })
	}
	b.update(func(r *report.Report) { r.MTU = nil })
	for lo := 1; lo <= maxHops && t.end == 0 && ctx.Err() == nil; lo += group {
		heard := t.round(ctx, l, lo, min(lo+group-1, maxHops))
		t.rep.Rounds = 1
		publish()
		if !heard {
			break
		}
	}
	var mtu sync.WaitGroup
	defer mtu.Wait()
	reached := t.rep.Reached
	mtu.Go(func() {
		start := time.Now()
		m := l.pathMTU(ctx, dest, reached)
		if ctx.Err() == nil {
			b.update(func(r *report.Report) { r.MTU = m })
			l.trace("mtu "+dest.String(), start, m.Unknown)
		}
	})
	for n := 1; (rounds == 0 || n < rounds) && ctx.Err() == nil; n++ {
		every := RoundEvery
		if rounds > 0 {
			every /= 4 // a few rounds for `plumb why`, which waits for them
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(every):
		}
		last := t.end
		if last == 0 { // a little further than anything has answered from
			last = min(len(t.trimmed())+2, maxHops)
		}
		t.round(ctx, l, 1, last)
		t.rep.Rounds++
		publish()
	}
	t.wg.Wait() // the names, for the last copy
	publish()
}

// round probes the distances from lo to hi once and reports whether
// anything answered.
func (t *path) round(ctx context.Context, l *Live, lo, hi int) (heard bool) {
	got := make([]answer, hi-lo+1)
	var wg sync.WaitGroup
	for ttl := lo; ttl <= hi && ctx.Err() == nil; ttl++ {
		wg.Go(func() { got[ttl-lo] = t.p.probe(ttl, 0, probeTimeout) })
		select { // spread out: bursts are dropped more than single packets
		case <-ctx.Done():
		case <-time.After(15 * time.Millisecond):
		}
	}
	wg.Wait()
	if ctx.Err() != nil {
		return false
	}
	for i, a := range got {
		ttl := lo + i
		if a.kind == failed {
			t.rep.Err = cause(a.err) // the link went down, say: no probe was lost
			continue
		}
		t.rep.Err = ""
		for len(t.rep.Hops) < ttl {
			t.rep.Hops = append(t.rep.Hops, report.Hop{})
		}
		record(&t.rep.Hops[ttl-1], a)
		if a.kind == silent {
			continue
		}
		heard = true
		t.lookup(ctx, l, a.from)
		if a.kind == arrived || a.kind == blocked {
			t.rep.Reached = a.kind == arrived
			if t.rep.Blocked = ""; a.kind == blocked {
				t.rep.Blocked = blockedCode(t.rep.Dest.Is6(), a.code)
			}
			t.end = ttl
			t.rep.Hops = t.rep.Hops[:ttl] // further probes reached the same place
			break
		}
	}
	return heard
}

func record(h *report.Hop, a answer) {
	h.Sent++
	past := time.Duration(-1)
	if a.kind != silent {
		h.Got++
		h.Last, past = a.rtt, a.rtt
		h.Sum += a.rtt
		h.Worst = max(h.Worst, a.rtt)
		if h.Best == 0 || a.rtt < h.Best {
			h.Best = a.rtt
		}
		i := slices.IndexFunc(h.Addrs, func(x report.HopAddr) bool { return x.Addr == a.from })
		if i < 0 {
			h.Addrs = append(h.Addrs, report.HopAddr{Addr: a.from})
			i = len(h.Addrs) - 1
		}
		h.Addrs[i].Got++
	}
	if h.Past = append(h.Past, past); len(h.Past) > report.PastLen {
		h.Past = h.Past[1:]
	}
}

// lookup finds a router's name, without anything waiting for it.
func (t *path) lookup(ctx context.Context, l *Live, a netip.Addr) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.name[a]; ok {
		return
	}
	t.name[a] = ""
	if l.lookup != nil {
		return // a test: no reverse lookups
	}
	t.wg.Go(func() {
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		names, err := net.DefaultResolver.LookupAddr(ctx, a.String())
		if err == nil && len(names) > 0 {
			t.mu.Lock()
			t.name[a] = strings.TrimSuffix(names[0], ".")
			t.mu.Unlock()
		}
	})
}

// trimmed is the hops without the silence after the last that answered.
func (t *path) trimmed() []report.Hop {
	h := t.rep.Hops
	for len(h) > 0 && h[len(h)-1].Got == 0 {
		h = h[:len(h)-1]
	}
	return h
}

// copy is the path as it is now, sharing nothing with t.
func (t *path) copy() report.Path {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := t.rep
	hops := t.trimmed()
	// A router that blocks answers twice: for the probe that ran out of
	// hops at it, and for the next, which it would not forward.
	if n := len(hops); out.Blocked != "" && n > 1 && len(hops[n-2].Addrs) == 1 && len(hops[n-1].Addrs) == 1 && hops[n-2].Addrs[0].Addr == hops[n-1].Addrs[0].Addr {
		hops = hops[:n-1]
	}
	out.Hops = slices.Clone(hops)
	for i := range out.Hops {
		h := &out.Hops[i]
		h.Past, h.Addrs = slices.Clone(h.Past), slices.Clone(h.Addrs)
		for j := range h.Addrs {
			h.Addrs[j].Name = t.name[h.Addrs[j].Addr]
		}
		slices.SortStableFunc(h.Addrs, func(a, b report.HopAddr) int { return b.Got - a.Got })
	}
	return out
}
