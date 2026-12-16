package dns

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
)

// TestReal walks to a few well-known names on the real internet, by hand:
// PLUMB_LIVE=1 go test ./internal/dns -run Real -v
func TestReal(t *testing.T) {
	if os.Getenv("PLUMB_LIVE") == "" {
		t.Skip("set PLUMB_LIVE=1 to ask real servers")
	}
	w := NewWalker(func(ctx context.Context, n string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", n)
	})
	for _, n := range []string{"example.com", "www.wikipedia.org", "nothing-here.example.com"} {
		for _, s := range w.Walk(context.Background(), n, TypeA) {
			t.Logf("%-16s %-24s %-16s %7.1fms %-9s %s %s", s.Zone, s.Server, s.Addr, float64(s.Time.Microseconds())/1000, s.Result, s.To, s.Err)
		}
	}
}
