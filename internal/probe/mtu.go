package probe

import (
	"context"
	"net/netip"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/report"
)

// pathMTU looks for the largest packet that reaches dest without being
// split: it sends packets that may not be, smaller and smaller.
func (l *Live) pathMTU(ctx context.Context, dest netip.Addr, answers bool) *report.MTU {
	r := routeTo(dest)
	m := &report.MTU{Link: r.MTU}
	if r.Err != "" || r.MTU == 0 {
		m.Unknown = "this machine has no route to the target"
		return m
	}
	p, err := newPinger(dest, true)
	if err != nil {
		m.Unknown = cause(err)
		return m
	}
	defer p.close()
	m.TestedBy = p.method()
	least := 576 // what every IPv4 host must accept
	if dest.Is6() {
		least = 1280
	}
	searchMTU(ctx, m, least, answers, func(size int) answer {
		return p.probe(64, size, 800*time.Millisecond)
	})
	return m
}

// searchMTU fills m in from what try says of packets of some sizes.
func searchMTU(ctx context.Context, m *report.MTU, least int, answers bool, try func(size int) answer) {
	// twice asks again after silence: one lost packet is no evidence.
	twice := func(size int) answer {
		a := try(size)
		if a.kind == silent && ctx.Err() == nil {
			a = try(size)
		}
		return a
	}
	size := min(m.Link, 9000) // loopback's is 16 KiB or more, and not worth it
	for range 4 {             // each router with a smaller link may say so
		a := twice(size)
		if ctx.Err() != nil {
			return
		}
		if a.kind == arrived {
			m.Path = size
			return
		}
		if a.kind != tooBig || a.mtu >= size || a.mtu < least {
			break
		}
		m.Limit, size = a.mtu, a.mtu
		if a.from.IsValid() {
			m.By = a.from.String()
		}
	}
	if !answers {
		if m.Limit == 0 {
			m.Unknown = "the target does not answer these probes"
		}
		return
	}
	if a := twice(least); a.kind != arrived {
		m.Unknown = "the target answers small probes only, or not always"
		return
	}
	m.Path, m.TooBig = least, size
	for m.TooBig-m.Path > 8 && ctx.Err() == nil {
		mid := (m.Path + m.TooBig) / 2
		if a := twice(mid); a.kind == arrived {
			m.Path = mid
		} else {
			m.TooBig = mid
		}
	}
}
