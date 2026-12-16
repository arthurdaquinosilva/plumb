package probe

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"

	"github.com/arthurdaquinosilva/plumb/internal/report"
)

var routeSeq atomic.Int32

// kernelRoute asks the routing socket (route(4)) which entry of the table
// leads to a, as `route get` does. Reading needs no privilege.
func kernelRoute(a netip.Addr, r *report.Route) error {
	fd, err := unix.Socket(unix.AF_ROUTE, unix.SOCK_RAW, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	tv := unix.NsecToTimeval(int64(500 * time.Millisecond))
	unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	seq := int(routeSeq.Add(1))
	addrs := make([]route.Addr, unix.RTAX_IFP+1)
	if a.Is4() {
		addrs[unix.RTAX_DST] = &route.Inet4Addr{IP: a.As4()}
	} else {
		zone := 0
		if i, err := net.InterfaceByName(a.Zone()); err == nil {
			zone = i.Index
		}
		addrs[unix.RTAX_DST] = &route.Inet6Addr{IP: a.As16(), ZoneID: zone}
	}
	addrs[unix.RTAX_IFP] = &route.LinkAddr{} // ask for the interface too
	m := route.RouteMessage{Version: unix.RTM_VERSION, Type: unix.RTM_GET, Flags: unix.RTF_UP | unix.RTF_HOST,
		ID: uintptr(os.Getpid()), Seq: seq, Addrs: addrs}
	b, err := m.Marshal()
	if err != nil {
		return err
	}
	if _, err := unix.Write(fd, b); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for range 32 { // the socket also hears of every change to the table
		n, err := unix.Read(fd, buf)
		if err != nil {
			return err
		}
		ms, err := route.ParseRIB(route.RIBTypeRoute, buf[:n])
		if err != nil || len(ms) == 0 {
			continue
		}
		got, ok := ms[0].(*route.RouteMessage)
		if !ok || got.Seq != seq || int(got.ID) != os.Getpid() {
			continue
		}
		if i, err := net.InterfaceByIndex(got.Index); err == nil {
			r.Iface = i.Name
		}
		if got.Flags&unix.RTF_GATEWAY != 0 && len(got.Addrs) > unix.RTAX_GATEWAY {
			if gw := addrIn(got.Addrs[unix.RTAX_GATEWAY]); gw.IsValid() {
				r.Gateway = gw.String()
			}
		}
		r.Prefix = matching(a, got.Index)
		return nil
	}
	return errors.New("no answer from the routing socket")
}

// matching is the entry of the routing table that leads to a, the most
// specific one, as `netstat -rn` lists them. The routing socket does not
// say: it answers with an entry macOS made for a alone.
func matching(a netip.Addr, index int) string {
	family := unix.AF_INET
	if a.Is6() {
		family = unix.AF_INET6
	}
	b, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
	if err != nil {
		return ""
	}
	ms, err := route.ParseRIB(route.RIBTypeRoute, b)
	if err != nil {
		return ""
	}
	var best netip.Prefix
	for _, m := range ms {
		r, ok := m.(*route.RouteMessage)
		if !ok || r.Index != index || r.Flags&unix.RTF_WASCLONED != 0 || len(r.Addrs) <= unix.RTAX_NETMASK {
			continue
		}
		dst := addrIn(r.Addrs[unix.RTAX_DST])
		if !dst.IsValid() {
			continue
		}
		bits := dst.BitLen()
		if r.Flags&unix.RTF_HOST == 0 {
			bits = 0
			for _, x := range addrIn(r.Addrs[unix.RTAX_NETMASK]).AsSlice() {
				for ; x&0x80 != 0; x <<= 1 {
					bits++
				}
			}
		}
		if p := netip.PrefixFrom(dst, bits); p.Contains(a.WithZone("")) && (!best.IsValid() || bits > best.Bits()) {
			best = p
		}
	}
	switch {
	case !best.IsValid():
		return ""
	case best.Bits() == 0:
		return "default"
	}
	return best.Masked().String()
}

func addrIn(a route.Addr) netip.Addr {
	switch x := a.(type) {
	case *route.Inet4Addr:
		return netip.AddrFrom4(x.IP)
	case *route.Inet6Addr:
		return netip.AddrFrom16(x.IP)
	}
	return netip.Addr{}
}

// systemProxies reads the proxies set in System Settings.
func systemProxies() (out []string) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	b, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return nil
	}
	return parseScutil(string(b))
}

func parseScutil(s string) (out []string) {
	v := map[string]string{}
	for line := range strings.Lines(s) {
		if k, val, ok := strings.Cut(line, " : "); ok {
			v[strings.TrimSpace(k)] = strings.TrimSpace(val)
		}
	}
	for _, k := range []string{"HTTP", "HTTPS", "SOCKS"} {
		if v[k+"Enable"] == "1" {
			out = append(out, fmt.Sprintf("%s %s:%s (System Settings)", k, v[k+"Proxy"], v[k+"Port"]))
		}
	}
	if v["ProxyAutoConfigEnable"] == "1" {
		out = append(out, "automatic, from "+withoutLogin(v["ProxyAutoConfigURLString"])+" (System Settings)")
	}
	return out
}
