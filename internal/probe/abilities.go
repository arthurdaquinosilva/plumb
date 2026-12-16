package probe

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
)

// Ability is something plumb needs from this machine, and whether it has it.
type Ability struct {
	Name     string
	OK       bool
	Optional bool // missing, it is not a fault: IPv6 on many networks
	Detail   string
}

// Abilities checks what plumb can measure here, without sending anything:
// opening a socket and asking the kernel for a route send no packet.
func Abilities() []Ability {
	var out []Ability
	add := func(name string, ok bool, detail string) {
		out = append(out, Ability{Name: name, OK: ok, Detail: detail})
	}
	for _, fam := range []struct{ name, addr string }{{"IPv4", "192.0.2.1"}, {"IPv6", "2001:db8::1"}} {
		r := routeTo(netip.MustParseAddr(fam.addr))
		switch {
		case r.Err != "":
			add(fam.name+" route", false, "none: "+r.Err+". Addresses of this kind cannot be reached from here; that is normal for IPv6 on many networks.")
			out[len(out)-1].Optional = fam.name == "IPv6"
		default:
			via := r.Gateway
			if via == "" {
				via = "no router"
			}
			tunnel := ""
			if r.Tunnel {
				tunnel = ", a VPN's"
			}
			add(fam.name+" route", true, fmt.Sprintf("out through %s%s, via %s, from %s (MTU %d)", r.Iface, tunnel, via, r.Source, r.MTU))
		}
		if r.Err != "" {
			continue
		}
		p, err := newPinger(netip.MustParseAddr(fam.addr), false)
		if err != nil {
			hint := "the path cannot be followed."
			if runtime.GOOS == "linux" {
				hint = "the path cannot be followed. Unprivileged UDP sockets with IP_RECVERR are needed; some sandboxes and seccomp profiles forbid them."
			}
			add(fam.name+" path probes", false, cause(err)+": "+hint)
			continue
		}
		add(fam.name+" path probes", true, p.method()+" probes work without root")
		p.close()
	}
	rs := resolvers()
	if len(rs) == 0 {
		add("resolvers", false, "none found in /etc/resolv.conf: the walk from the root still works, the system's answer may not")
	} else {
		var s []string
		for _, r := range rs {
			s = append(s, r.Addr().String())
		}
		add("resolvers", true, strings.Join(s, ", "))
	}
	if p := proxies(); len(p) > 0 {
		add("proxy", true, fmt.Sprintf("configured: %v. plumb connects directly, so it may see what your browser does not", p))
	}
	switch runtime.GOOS {
	case "darwin":
		_, err := os.Stat("/usr/sbin/lsof")
		add("this machine's sockets", err == nil, "from lsof: your own programs only, others' need root")
	case "linux":
		_, err := os.Stat("/proc/net/tcp")
		add("this machine's sockets", err == nil, "from /proc: every socket, the names of your own programs only")
	}
	if _, err := exec.LookPath("lsof"); err != nil && runtime.GOOS == "darwin" {
		add("lsof", false, "not found on PATH; the Machine view uses /usr/sbin/lsof")
	}
	return out
}
