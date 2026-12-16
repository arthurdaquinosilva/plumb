package probe

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/arthurdaquinosilva/plumb/internal/target"
)

func TestLocalLoopback(t *testing.T) {
	l := &Live{}
	got := l.local(target.Target{Host: "localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")})
	r := got.Routes[0]
	if !strings.HasPrefix(r.Iface, "lo") || r.Source.String() != "127.0.0.1" || r.Gateway != "" || r.MTU < 1500 || r.Err != "" {
		t.Errorf("%+v", r)
	}
	t.Logf("%+v", l.local(target.Target{Host: "localhost"}, nil))
}

func TestResolvConf(t *testing.T) {
	got := resolvConf(strings.NewReader("# x\nsearch home\nnameserver fe80::1%en0\nnameserver 10.0.0.1 \nnameserver bad\n"))
	if len(got) != 2 || got[0].String() != "[fe80::1%en0]:53" || got[1].String() != "10.0.0.1:53" {
		t.Errorf("%v", got)
	}
}

func TestHosts(t *testing.T) {
	got := hostsFor(strings.NewReader("127.0.0.1 localhost # shop.example\n10.0.0.5\tother Shop.Example\n::1 x\n"), "shop.example")
	if !slices.Equal(got, []netip.Addr{netip.MustParseAddr("10.0.0.5")}) {
		t.Errorf("%v", got)
	}
}

func TestProxiesHideLogins(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "http://me:hunter2@proxy.example:3128")
	t.Setenv("ALL_PROXY", "me:hunter2@proxy.example:1080")
	got := strings.Join(proxies(), "|")
	if strings.Contains(got, "hunter2") || !strings.Contains(got, "HTTPS_PROXY=http://proxy.example:3128") || !strings.Contains(got, "ALL_PROXY=proxy.example:1080") {
		t.Error(got)
	}
}
