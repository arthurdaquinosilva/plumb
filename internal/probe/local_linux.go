package probe

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"golang.org/x/sys/unix"

	"github.com/arthurdaquinosilva/plumb/internal/report"
)

// kernelRoute asks the kernel over netlink (rtnetlink(7)) which entry of
// its tables leads to a, as `ip route get` does. Reading needs no privilege.
func kernelRoute(a netip.Addr, r *report.Route) error {
	got, err := askRoute(a, 0)
	if err != nil {
		return err
	}
	r.Iface, r.MTU = got.iface, got.mtu
	if got.gateway.IsValid() {
		r.Gateway = got.gateway.String()
	}
	// Asked again for the table's entry itself (Linux 4.13 and later),
	// the kernel answers with the prefix that matched.
	if e, err := askRoute(a, unix.RTM_F_FIB_MATCH); err == nil {
		r.Prefix = "default"
		if e.bits > 0 && e.dst.IsValid() {
			r.Prefix = fmt.Sprintf("%s/%d", e.dst, e.bits)
		}
	}
	return nil
}

type routeEntry struct {
	dst, gateway netip.Addr
	bits, mtu    int
	iface        string
}

func askRoute(a netip.Addr, flags uint32) (e routeEntry, err error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return e, err
	}
	defer unix.Close(fd)
	tv := unix.NsecToTimeval(int64(500 * time.Millisecond))
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)

	family, ip := byte(unix.AF_INET), a.AsSlice()
	if a.Is6() {
		family = unix.AF_INET6
	}
	ne := binary.NativeEndian
	// nlmsghdr, rtmsg, then one attribute: the destination.
	b := make([]byte, unix.SizeofNlMsghdr+unix.SizeofRtMsg, 64)
	ne.PutUint16(b[4:], unix.RTM_GETROUTE)
	ne.PutUint16(b[6:], unix.NLM_F_REQUEST)
	ne.PutUint32(b[8:], 1) // sequence
	rt := b[unix.SizeofNlMsghdr:]
	rt[0], rt[1] = family, byte(a.BitLen())
	ne.PutUint32(rt[8:], flags)
	b = ne.AppendUint16(b, uint16(unix.SizeofRtAttr+len(ip)))
	b = ne.AppendUint16(b, unix.RTA_DST)
	b = append(b, ip...)
	if i, err := net.InterfaceByName(a.Zone()); err == nil {
		b = ne.AppendUint16(b, unix.SizeofRtAttr+4)
		b = ne.AppendUint16(b, unix.RTA_OIF)
		b = ne.AppendUint32(b, uint32(i.Index))
	}
	ne.PutUint32(b, uint32(len(b)))
	if err := unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return e, err
	}
	buf := make([]byte, 8192)
	n, _, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return e, err
	}
	return parseRoute(buf[:n])
}

// parseRoute reads the answer to RTM_GETROUTE.
func parseRoute(b []byte) (e routeEntry, err error) {
	ne := binary.NativeEndian
	if len(b) < unix.SizeofNlMsghdr+4 {
		return e, errors.New("short netlink answer")
	}
	if size := int(ne.Uint32(b)); size >= unix.SizeofNlMsghdr && size <= len(b) {
		b = b[:size]
	}
	typ := ne.Uint16(b[4:])
	b = b[unix.SizeofNlMsghdr:]
	if typ == unix.NLMSG_ERROR {
		// The length field may have cut the message to its header alone.
		if len(b) < 4 {
			return e, errors.New("short netlink error")
		}
		return e, unix.Errno(-int32(ne.Uint32(b)))
	}
	if typ != unix.RTM_NEWROUTE || len(b) < unix.SizeofRtMsg {
		return e, errors.New("unexpected netlink answer")
	}
	e.bits = int(b[1])
	b = b[unix.SizeofRtMsg:]
	for len(b) >= unix.SizeofRtAttr {
		size, kind := int(ne.Uint16(b)), ne.Uint16(b[2:])
		if size < unix.SizeofRtAttr || size > len(b) {
			break
		}
		v := b[unix.SizeofRtAttr:size]
		switch kind {
		case unix.RTA_DST:
			e.dst, _ = netip.AddrFromSlice(v)
		case unix.RTA_GATEWAY:
			e.gateway, _ = netip.AddrFromSlice(v)
		case unix.RTA_OIF:
			if len(v) == 4 {
				if i, err := net.InterfaceByIndex(int(ne.Uint32(v))); err == nil {
					e.iface = i.Name
				}
			}
		case unix.RTA_METRICS:
			for len(v) >= unix.SizeofRtAttr+4 {
				l := int(ne.Uint16(v))
				if ne.Uint16(v[2:]) == unix.RTAX_MTU {
					e.mtu = int(ne.Uint32(v[4:]))
				}
				if l = (l + 3) &^ 3; l < unix.SizeofRtAttr || l > len(v) {
					break
				}
				v = v[l:]
			}
		}
		if size = (size + 3) &^ 3; size > len(b) {
			break
		}
		b = b[size:]
	}
	return e, nil
}

// systemProxies: on Linux the environment is all there is in common.
func systemProxies() []string { return nil }
