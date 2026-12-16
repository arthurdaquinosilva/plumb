package probe

import (
	"net/netip"
	"time"
)

// What came back of a probe.
type kind int

const (
	silent   kind = iota // nothing, in time
	exceeded             // a router: the packet had run out of hops (TTL)
	arrived              // the target itself
	blocked              // someone will not deliver it: code says why
	tooBig               // it does not fit the next link: mtu says what does
	failed               // it was never sent
)

type answer struct {
	kind kind
	from netip.Addr
	rtt  time.Duration
	code int
	mtu  int
	err  error
}

// pinger sends small packets that only a given number of routers will
// forward, and says what came back of each. It may be used by several
// goroutines, for different distances.
type pinger interface {
	// probe waits for what comes back of one packet. size is the whole
	// packet's, IP header included; 0 is the smallest.
	probe(ttl, size int, timeout time.Duration) answer
	method() string
	close()
}

// blockedCode names the reasons a router gives for not forwarding.
func blockedCode(v6 bool, code int) string {
	if v6 {
		switch code {
		case 0:
			return "no route to the target"
		case 1, 5, 6:
			return "forbidden by a firewall"
		case 3:
			return "the target does not answer on its own network"
		}
		return "unreachable"
	}
	switch code {
	case 0, 6:
		return "no route to the target's network"
	case 1, 7:
		return "the target does not answer on its own network"
	case 9, 10, 13:
		return "forbidden by a firewall"
	}
	return "unreachable"
}
