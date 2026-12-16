package probe

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// TestLab measures the test network of scripts/lab/lab.sh, which names the
// scenario in PLUMB_LAB (make lab).
func TestLab(t *testing.T) {
	scenario := os.Getenv("PLUMB_LAB")
	if scenario == "" {
		t.Skip("make lab runs this inside the test network")
	}
	if os.Getuid() == 0 {
		t.Error("running as root proves little")
	}
	for _, host := range []string{"10.4.0.2", "fd04::2"} {
		t.Run(host, func(t *testing.T) {
			tg, _ := target.Parse("http://" + (target.Target{Host: host, Port: 80}).HostPort())
			l := &Live{UserAgent: "plumb/lab", timeout: 2 * time.Second, resolver: nil}
			r := l.Once(context.Background(), tg)
			v4 := tg.IP.Is4()
			if r.Path == nil || r.TCP == nil || r.MTU == nil {
				t.Fatalf("incomplete: %+v", r)
			}
			hops, tcp := r.Path.Hops, r.TCP.Attempts[0]
			t.Logf("route %+v\ntcp %+v %+v\nmtu %+v\nreached %v blocked %q", r.Local.Routes, tcp, tcp.Info, r.MTU, r.Path.Reached, r.Path.Blocked)
			for i, h := range hops {
				t.Logf("%2d %v sent %d got %d avg %v", i+1, h.Addrs, h.Sent, h.Got, h.Avg())
			}
			want := func(ok bool, what string) {
				t.Helper()
				if !ok {
					t.Error("not as expected:", what)
				}
			}
			if rt := r.Local.Routes[0]; true {
				want(rt.Iface == "tor1" && rt.Gateway != "" && rt.Prefix == "default" && rt.MTU == 1500, "the route")
			}
			whole := func() {
				t.Helper()
				want(len(hops) == 4 && r.Path.Reached, "four hops, to the target")
				want(tcp.Outcome == report.Connected, "a connection")
			}
			if !v4 { // the faults are in IPv4, or in the links
				switch scenario {
				case "quiet", "limited", "drop", "reset", "prohibited", "blackhole", "noroute":
					whole()
					return
				}
			}
			switch scenario {
			case "plain":
				whole()
				want(hops[0].Loss() == 0 && hops[3].Loss() == 0, "no loss")
				want(r.MTU.Path == 1500, "1500 bytes get through")
				want(r.HTTP != nil && r.HTTP.Hops[0].Status == 200, "a page")
			case "delay":
				whole()
				want(hops[1].Avg() < 20*time.Millisecond && hops[2].Avg() > 35*time.Millisecond && hops[3].Avg() > 35*time.Millisecond, "40 ms from r3 on")
				want(tcp.Time > 35*time.Millisecond && tcp.Info.RTT > 35*time.Millisecond, "a slower handshake")
			case "loss":
				want(hops[0].Loss() == 0 && hops[1].Loss() == 0, "no loss before the bad link")
			case "quiet":
				whole()
				want(hops[1].Got == 0 && hops[2].Got == hops[2].Sent, "only r2 is silent")
			case "limited":
				whole()
				want(hops[1].Got < hops[1].Sent && hops[3].Loss() == 0, "r2 answers now and then; nothing is lost")
			case "drop":
				want(tcp.Outcome == report.TimedOut && r.Path.Reached, "silence from the port, though the machine answers")
			case "reset":
				want(tcp.Outcome == report.Refused, "a refusal")
			case "prohibited":
				want(r.Path.Blocked == "forbidden by a firewall" && !r.Path.Reached && len(hops) == 3, "r3 says it forbids")
				want(tcp.Outcome == report.Unreachable, "unreachable")
			case "mtu":
				whole()
				want(r.MTU.Path == 1400 && r.MTU.Limit == 1400 && r.MTU.By != "", "r3 says 1400")
			case "blackhole":
				whole()
				want(r.MTU.Path > 1390 && r.MTU.Path <= 1400 && r.MTU.Limit == 0, "1400, found by trying")
			case "noroute":
				want(r.Path.Blocked != "" && len(hops) == 1 && tcp.Outcome == report.Unreachable, "r1 has no route")
			default:
				t.Fatal("unknown scenario", scenario)
			}
		})
	}
}
