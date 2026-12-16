// Package conns lists this machine's own sockets: which programs wait for
// connections, and which are connected to whom. It sends nothing.
package conns

import (
	"cmp"
	"net/netip"
	"slices"
)

// Socket is a TCP or UDP socket.
type Socket struct {
	Proto  string         // tcp or udp
	Local  netip.AddrPort // an unspecified address is all of them
	Remote netip.AddrPort // invalid when there is none
	State  string         // of TCP, as the RFC calls it: LISTEN, ESTABLISHED
	PID    int            // 0 when it is another user's
	Name   string         // of the program, when known
	Count  int            // how many like it, when they were merged
}

// Listening reports whether the socket waits for others to connect.
func (s Socket) Listening() bool {
	return s.State == "LISTEN" || s.Proto == "udp" && !s.Remote.IsValid()
}

// Reach is who can connect to a listening socket.
type Reach int

// Reaches.
const (
	Nobody    Reach = iota // not listening
	Machine                // only programs on this machine
	Interface              // whoever reaches one of its addresses
	Everyone               // whoever reaches any of them
)

// Reach says who can connect, as far as the address it listens on allows.
// A firewall may allow less.
func (s Socket) Reach() Reach {
	switch a := s.Local.Addr(); {
	case !s.Listening():
		return Nobody
	case a.IsLoopback():
		return Machine
	case a.IsUnspecified():
		return Everyone
	}
	return Interface
}

// arrange sorts sockets, listening ones first, and merges those that only
// differ in what the list does not show: a program listening for IPv4 and
// IPv6 alike, or on one port with several workers.
func arrange(in []Socket) []Socket {
	var out []Socket
	for _, s := range in {
		s.Count = 1
		if s.Listening() {
			i := slices.IndexFunc(out, func(o Socket) bool {
				return o.Listening() && o.Proto == s.Proto && o.Name == s.Name && o.Local.Port() == s.Local.Port() && o.Reach() == s.Reach() &&
					(o.Local.Addr() == s.Local.Addr() || s.Reach() != Interface)
			})
			if i >= 0 {
				out[i].Count++
				continue
			}
		}
		out = append(out, s)
	}
	slices.SortStableFunc(out, func(a, b Socket) int {
		return cmp.Or(
			cmp.Compare(rank(a), rank(b)),
			cmp.Compare(a.Proto, b.Proto),
			cmp.Compare(portKey(a), portKey(b)),
			cmp.Compare(a.Name, b.Name),
			a.Remote.Compare(b.Remote),
		)
	})
	return out
}

func rank(s Socket) int {
	switch {
	case s.Listening() && s.Proto == "tcp":
		return 0
	case s.State == "ESTABLISHED":
		return 1
	case s.Proto == "tcp":
		return 2
	case s.Remote.IsValid():
		return 3
	}
	return 4
}

func portKey(s Socket) uint16 {
	if s.Listening() {
		return s.Local.Port()
	}
	return 0
}

// Demo is a made-up machine's sockets.
func Demo() []Socket {
	ap := netip.MustParseAddrPort
	return arrange([]Socket{
		{Proto: "tcp", Local: ap("0.0.0.0:22"), State: "LISTEN", PID: 1, Name: "launchd"},
		{Proto: "tcp", Local: ap("[::]:22"), State: "LISTEN", PID: 1, Name: "launchd"},
		{Proto: "tcp", Local: ap("127.0.0.1:5432"), State: "LISTEN", PID: 612, Name: "postgres"},
		{Proto: "tcp", Local: ap("[::1]:5432"), State: "LISTEN", PID: 612, Name: "postgres"},
		{Proto: "tcp", Local: ap("[::]:3000"), State: "LISTEN", PID: 4711, Name: "node"},
		{Proto: "tcp", Local: ap("127.0.0.1:6379"), State: "LISTEN", PID: 655, Name: "redis-server"},
		{Proto: "tcp", Local: ap("192.168.1.23:52114"), Remote: ap("203.0.113.40:443"), State: "ESTABLISHED", PID: 880, Name: "firefox"},
		{Proto: "tcp", Local: ap("192.168.1.23:52120"), Remote: ap("198.51.100.7:443"), State: "ESTABLISHED", PID: 880, Name: "firefox"},
		{Proto: "tcp", Local: ap("127.0.0.1:50211"), Remote: ap("127.0.0.1:5432"), State: "ESTABLISHED", PID: 4711, Name: "node"},
		{Proto: "tcp", Local: ap("127.0.0.1:5432"), Remote: ap("127.0.0.1:50211"), State: "ESTABLISHED", PID: 612, Name: "postgres"},
		{Proto: "tcp", Local: ap("192.168.1.23:52044"), Remote: ap("198.51.100.22:22"), State: "ESTABLISHED", PID: 901, Name: "ssh"},
		{Proto: "tcp", Local: ap("192.168.1.23:51990"), Remote: ap("203.0.113.9:443"), State: "CLOSE_WAIT", PID: 733, Name: "syncer"},
		{Proto: "tcp", Local: ap("192.168.1.23:51991"), Remote: ap("203.0.113.9:443"), State: "CLOSE_WAIT", PID: 733, Name: "syncer"},
		{Proto: "tcp", Local: ap("192.168.1.23:52099"), Remote: ap("203.0.113.88:8443"), State: "SYN_SENT", PID: 733, Name: "syncer"},
		{Proto: "tcp", Local: ap("192.168.1.23:52101"), Remote: ap("203.0.113.40:443"), State: "TIME_WAIT"},
		{Proto: "udp", Local: ap("0.0.0.0:5353"), PID: 402, Name: "mDNSResponder"},
		{Proto: "udp", Local: ap("192.168.1.23:61022"), Remote: ap("203.0.113.40:443"), PID: 880, Name: "firefox"},
	})
}
