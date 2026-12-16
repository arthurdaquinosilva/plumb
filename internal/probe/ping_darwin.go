package probe

import (
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// icmpPinger sends ICMP echo requests on a datagram socket, which macOS
// lets anyone open. Errors from routers arrive on it like answers do: for
// IPv4 with their IP header in front, for IPv6 without.
type icmpPinger struct {
	dest netip.Addr
	to   unix.Sockaddr
	id   uint16
	done chan struct{}

	mu      sync.Mutex // one probe at a time sets the TTL and sends
	fd      int
	seq     uint16
	waiting map[uint16]chan answer
	closed  bool
}

func newPinger(dest netip.Addr, whole bool) (pinger, error) {
	family, proto := unix.AF_INET, unix.IPPROTO_ICMP
	if dest.Is6() {
		family, proto = unix.AF_INET6, unix.IPPROTO_ICMPV6
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM, proto)
	if err != nil {
		return nil, err
	}
	unix.CloseOnExec(fd)
	if whole && dest.Is4() { // IPv6 routers never split packets
		if err := unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_DONTFRAG, 1); err != nil {
			unix.Close(fd)
			return nil, err
		}
	}
	// Reads end now and then, to see whether the pinger was closed.
	tv := unix.NsecToTimeval(int64(200 * time.Millisecond))
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	p := &icmpPinger{dest: dest, fd: fd, id: uint16(rand.Uint32()), seq: uint16(rand.Uint32()),
		waiting: map[uint16]chan answer{}, done: make(chan struct{})}
	if dest.Is4() {
		p.to = &unix.SockaddrInet4{Addr: dest.As4()}
	} else {
		sa := &unix.SockaddrInet6{Addr: dest.As16()}
		if i, err := net.InterfaceByName(dest.Zone()); err == nil {
			sa.ZoneId = uint32(i.Index)
		}
		p.to = sa
	}
	go p.read()
	return p, nil
}

func (p *icmpPinger) method() string { return "ICMP echo" }

func (p *icmpPinger) close() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	<-p.done
	unix.Close(p.fd)
}

func (p *icmpPinger) read() {
	defer close(p.done)
	b := make([]byte, 65536)
	for {
		n, from, err := unix.Recvfrom(p.fd, b, 0)
		now := time.Now()
		p.mu.Lock()
		closed := p.closed
		p.mu.Unlock()
		if closed {
			return
		}
		if err != nil {
			if !errors.Is(err, unix.EAGAIN) && !errors.Is(err, unix.EINTR) {
				time.Sleep(50 * time.Millisecond) // whatever it is, do not spin
			}
			continue
		}
		var a answer
		var id, seq uint16
		ok := false
		switch sa := from.(type) {
		case *unix.SockaddrInet4:
			a, id, seq, ok = parseICMP4(b[:n], p.dest)
			a.from = netip.AddrFrom4(sa.Addr)
		case *unix.SockaddrInet6:
			a, id, seq, ok = parseICMP6(b[:n], p.dest)
			a.from = netip.AddrFrom16(sa.Addr)
		}
		if !ok || id != p.id {
			continue // another program's ping
		}
		p.mu.Lock()
		ch := p.waiting[seq]
		delete(p.waiting, seq)
		p.mu.Unlock()
		if ch != nil {
			a.rtt = time.Duration(now.UnixNano()) // when: probe knows since when
			ch <- a
		}
	}
}

func (p *icmpPinger) probe(ttl, size int, timeout time.Duration) answer {
	header, level, opt := 20, unix.IPPROTO_IP, unix.IP_TTL
	if p.dest.Is6() {
		header, level, opt = 40, unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	ch := make(chan answer, 1)
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return answer{kind: failed, err: net.ErrClosed}
	}
	p.seq++
	seq := p.seq
	p.waiting[seq] = ch
	err := unix.SetsockoptInt(p.fd, level, opt, ttl)
	start := time.Now()
	if err == nil {
		err = unix.Sendto(p.fd, echoRequest(p.dest.Is6(), p.id, seq, size-header), 0, p.to)
	}
	p.mu.Unlock()
	forget := func() {
		p.mu.Lock()
		delete(p.waiting, seq)
		p.mu.Unlock()
	}
	if err != nil {
		forget()
		if errors.Is(err, unix.EMSGSIZE) {
			return answer{kind: tooBig}
		}
		return answer{kind: failed, err: err}
	}
	select {
	case a := <-ch:
		a.rtt = max(0, a.rtt-time.Duration(start.UnixNano()))
		return a
	case <-time.After(timeout):
		forget()
		return answer{kind: silent}
	}
}
