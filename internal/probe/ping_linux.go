package probe

import (
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// udpPinger sends UDP packets to ports where nothing listens. Linux hands
// a socket the ICMP errors about its packets on its error queue, when it
// asks (IP_RECVERR, ip(7)): anyone may, where ICMP sockets depend on a
// setting (net.ipv4.ping_group_range).
//
// Each distance has a socket of its own, so there is never a doubt which
// probe an error is about, and its packets keep to one path.
type udpPinger struct {
	dest  netip.Addr
	whole bool
	zone  uint32
	mu    sync.Mutex
	socks map[int]*udpSock
}

type udpSock struct {
	mu  sync.Mutex
	fd  int
	seq uint64
}

func newPinger(dest netip.Addr, whole bool) (pinger, error) {
	p := &udpPinger{dest: dest, whole: whole, socks: map[int]*udpSock{}}
	if i, err := net.InterfaceByName(dest.Zone()); err == nil {
		p.zone = uint32(i.Index)
	}
	_, err := p.sock(1) // say now whether sockets work at all
	return p, err
}

func (p *udpPinger) method() string { return "UDP" }

func (p *udpPinger) close() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.socks {
		s.mu.Lock()
		unix.Close(s.fd)
		s.fd = -1
		s.mu.Unlock()
	}
}

func (p *udpPinger) sock(ttl int) (*udpSock, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if s := p.socks[ttl]; s != nil {
		return s, nil
	}
	family, level, recvErr, hops, mtu := unix.AF_INET, unix.IPPROTO_IP, unix.IP_RECVERR, unix.IP_TTL, unix.IP_MTU_DISCOVER
	if p.dest.Is6() {
		family, level, recvErr, hops, mtu = unix.AF_INET6, unix.IPPROTO_IPV6, unix.IPV6_RECVERR, unix.IPV6_UNICAST_HOPS, unix.IPV6_MTU_DISCOVER
	}
	fd, err := unix.Socket(family, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC|unix.SOCK_NONBLOCK, unix.IPPROTO_UDP)
	if err != nil {
		return nil, err
	}
	err = errors.Join(unix.SetsockoptInt(fd, level, recvErr, 1), unix.SetsockoptInt(fd, level, hops, ttl))
	if err == nil && p.whole { // "do not fragment", and ignore what the kernel remembers
		err = unix.SetsockoptInt(fd, level, mtu, unix.IP_PMTUDISC_PROBE)
	}
	if err != nil {
		unix.Close(fd)
		return nil, err
	}
	s := &udpSock{fd: fd, seq: rand.Uint64()}
	p.socks[ttl] = s
	return s, nil
}

func (p *udpPinger) probe(ttl, size int, timeout time.Duration) answer {
	s, err := p.sock(ttl)
	if err != nil {
		return answer{kind: failed, err: err}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.fd < 0 {
		return answer{kind: failed, err: net.ErrClosed}
	}
	header := 28
	if p.dest.Is6() {
		header = 48
	}
	for { // what came too late for the last probe
		if _, _, ok := recvErr(s.fd); !ok {
			break
		}
	}
	s.seq++
	payload := make([]byte, max(size-header, 16))
	binary.BigEndian.PutUint64(payload, s.seq)
	port := 33434 + ttl // where traceroute has always knocked
	var to unix.Sockaddr = &unix.SockaddrInet4{Port: port}
	if p.dest.Is6() {
		to = &unix.SockaddrInet6{Port: port, Addr: p.dest.As16(), ZoneId: p.zone}
	} else {
		to.(*unix.SockaddrInet4).Addr = p.dest.As4()
	}
	start := time.Now()
	err = unix.Sendto(s.fd, payload, 0, to)
	if err != nil && !errors.Is(err, unix.EMSGSIZE) {
		// A pending error of an earlier probe is reported here once.
		err = unix.Sendto(s.fd, payload, 0, to)
	}
	switch {
	case errors.Is(err, unix.EMSGSIZE):
		return answer{kind: tooBig}
	case err != nil:
		return answer{kind: failed, err: err}
	}
	for {
		left := timeout - time.Since(start)
		if left <= 0 {
			return answer{kind: silent}
		}
		fds := []unix.PollFd{{Fd: int32(s.fd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, int(left.Milliseconds())+1)
		now := time.Now()
		if err != nil && !errors.Is(err, unix.EINTR) {
			return answer{kind: failed, err: err}
		}
		if n <= 0 {
			continue
		}
		if fds[0].Revents&unix.POLLIN != 0 { // someone does listen on that port
			if _, from, err := unix.Recvfrom(s.fd, make([]byte, 1), 0); err == nil && addrOf(from) == p.dest.WithZone("") {
				return answer{kind: arrived, from: p.dest, rtt: now.Sub(start)}
			}
		}
		a, sent, ok := recvErr(s.fd)
		if !ok || len(sent) >= 8 && binary.BigEndian.Uint64(sent) != s.seq {
			continue // late; routers that quote too little are believed
		}
		if a.kind == blocked && a.from == p.dest.WithZone("") {
			a.kind = arrived // "port unreachable": the target, as hoped
		}
		a.rtt = now.Sub(start)
		return a
	}
}

func addrOf(sa unix.Sockaddr) netip.Addr {
	switch sa := sa.(type) {
	case *unix.SockaddrInet4:
		return netip.AddrFrom4(sa.Addr)
	case *unix.SockaddrInet6:
		return netip.AddrFrom16(sa.Addr)
	}
	return netip.Addr{}
}

// recvErr takes one error from fd's queue, with the payload of the packet
// it is about, as far as the router quoted it.
func recvErr(fd int) (a answer, sent []byte, ok bool) {
	b, oob := make([]byte, 64), make([]byte, 512)
	n, on, _, _, err := unix.Recvmsg(fd, b, oob, unix.MSG_ERRQUEUE|unix.MSG_DONTWAIT)
	if err != nil {
		return a, nil, false
	}
	cs, err := unix.ParseSocketControlMessage(oob[:on])
	if err != nil {
		return a, nil, false
	}
	for _, c := range cs {
		if c.Header.Level == unix.IPPROTO_IP && c.Header.Type == unix.IP_RECVERR ||
			c.Header.Level == unix.IPPROTO_IPV6 && c.Header.Type == unix.IPV6_RECVERR {
			if a, ok = parseSockErr(c.Data); ok {
				return a, b[:n], true
			}
		}
	}
	return a, nil, true // an error that says nothing: taken off the queue
}

// parseSockErr reads struct sock_extended_err (linux/errqueue.h) and the
// address after it, whose ICMP error it was.
func parseSockErr(b []byte) (a answer, ok bool) {
	if len(b) < 16 {
		return a, false
	}
	const local, icmp, icmp6 = 1, 2, 3
	origin, typ, code, info := b[4], b[5], int(b[6]), binary.NativeEndian.Uint32(b[8:])
	if sa := b[16:]; len(sa) >= 8 && binary.NativeEndian.Uint16(sa) == unix.AF_INET {
		a.from = netip.AddrFrom4([4]byte(sa[4:8]))
	} else if len(sa) >= 24 && binary.NativeEndian.Uint16(sa) == unix.AF_INET6 {
		a.from = netip.AddrFrom16([16]byte(sa[8:24]))
	}
	a.code = code
	switch {
	case origin == local && info > 0:
		a.kind, a.mtu = tooBig, int(min(info, 65535))
	case origin == icmp && typ == 11, origin == icmp6 && typ == 3:
		a.kind = exceeded
	case origin == icmp && typ == 3 && code == 4, origin == icmp6 && typ == 2:
		a.kind, a.mtu = tooBig, int(min(info, 65535))
	case origin == icmp && typ == 3, origin == icmp6 && typ == 1:
		a.kind = blocked
	default:
		return a, false
	}
	return a, true
}
