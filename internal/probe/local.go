package probe

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// local reads this machine's side: how it would send to each of addrs, or
// to anywhere when there are none yet. It sends nothing.
func (l *Live) local(t target.Target, addrs []netip.Addr) *report.Local {
	out := &report.Local{Proxies: proxies()}
	for _, s := range resolvers() {
		out.Resolvers = append(out.Resolvers, s.Addr().String())
	}
	if f, err := os.Open("/etc/hosts"); err == nil {
		out.Hosts = hostsFor(f, t.Host)
		f.Close()
	}
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 || !routable(i) {
			continue
		}
		out.Links++
		if isTunnel(i.Name) {
			out.Tunnels = append(out.Tunnels, i.Name)
		}
	}
	if len(addrs) == 0 {
		// Any address of the internet stands for the default route.
		for _, a := range []string{"192.0.2.1", "2001:db8::1"} {
			if r := routeTo(netip.MustParseAddr(a)); r.Err == "" {
				r.Default = true
				out.Routes = append(out.Routes, r)
			}
		}
		return out
	}
	for _, a := range addrs {
		r := routeTo(a)
		if !slices.ContainsFunc(out.Routes, func(o report.Route) bool { // one for each way out
			return o.Dest.Is4() == r.Dest.Is4() && o.Iface == r.Iface && o.Gateway == r.Gateway && o.Err == r.Err
		}) {
			out.Routes = append(out.Routes, r)
		}
	}
	return out
}

// routeTo asks the kernel for the route to a, and for the source address
// it would use: connecting a UDP socket chooses both and sends nothing.
func routeTo(a netip.Addr) report.Route {
	r := report.Route{Dest: a}
	c, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(a, 9)))
	if err != nil {
		r.Err = cause(err)
		return r
	}
	r.Source = c.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap().WithZone("")
	c.Close()
	if err := kernelRoute(a, &r); err != nil && r.Iface == "" {
		r.Iface = ifaceWith(r.Source)
	}
	if i, err := net.InterfaceByName(r.Iface); err == nil {
		if r.MTU == 0 {
			r.MTU = i.MTU
		}
		r.Tunnel = isTunnel(i.Name)
	}
	return r
}

func ifaceWith(a netip.Addr) string {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		addrs, _ := i.Addrs()
		for _, n := range addrs {
			if p, err := netip.ParsePrefix(n.String()); err == nil && p.Addr() == a {
				return i.Name
			}
		}
	}
	return ""
}

// routable reports whether i has an address others can answer to, which
// the tunnels macOS keeps for itself (utun0…) do not.
func routable(i net.Interface) bool {
	addrs, _ := i.Addrs()
	for _, n := range addrs {
		if p, err := netip.ParsePrefix(n.String()); err == nil && p.Addr().IsGlobalUnicast() {
			return true
		}
	}
	return false
}

// isTunnel goes by the names VPNs give their interfaces.
func isTunnel(name string) bool {
	for _, p := range []string{"utun", "tun", "tap", "wg", "ppp", "ipsec", "tailscale", "nordlynx", "zt", "gpd", "cscotun", "proton"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// resolvConf reads the name servers of a resolv.conf.
func resolvConf(r io.Reader) (out []netip.AddrPort) {
	sc := bufio.NewScanner(io.LimitReader(r, 1<<20))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 || f[0] != "nameserver" || len(out) == 3 { // the C library reads three
			continue
		}
		if a, err := netip.ParseAddr(f[1]); err == nil {
			out = append(out, netip.AddrPortFrom(a, 53))
		}
	}
	return out
}

func resolvers() []netip.AddrPort {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	return resolvConf(f)
}

// hostsFor returns the addresses a hosts file gives name.
func hostsFor(r io.Reader, name string) (out []netip.Addr) {
	sc := bufio.NewScanner(io.LimitReader(r, 8<<20))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(line)
		if len(f) < 2 || !slices.ContainsFunc(f[1:], func(h string) bool { return strings.EqualFold(strings.TrimSuffix(h, "."), name) }) {
			continue
		}
		if a, err := netip.ParseAddr(f[0]); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// proxies lists the proxies other programs here would use, without logins.
func proxies() (out []string) {
	for _, v := range []string{"HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY"} {
		s := os.Getenv(v)
		if s == "" {
			s = os.Getenv(strings.ToLower(v))
		}
		if s != "" {
			out = append(out, v+"="+withoutLogin(s))
		}
	}
	return append(out, systemProxies()...)
}

func withoutLogin(s string) string {
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return u.Scheme + "://" + u.Host
	}
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	return s
}
