package explain

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/dns"
	"github.com/arthurdaquinosilva/plumb/internal/probe"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

var t0 = time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)

func demo(t testing.TB, addr string, f func(*report.Report)) (*report.Report, Judgement) {
	t.Helper()
	tg, err := target.Parse(addr)
	if err != nil {
		t.Fatal(err)
	}
	r := (&probe.Demo{Now: func() time.Time { return t0 }}).Report(tg, 1, 40)
	if f != nil {
		f(&r)
	}
	return &r, Judge(&r, t0)
}

// Each of the demo's targets is broken in its own way, and the first
// finding names it.
func TestDemoTargets(t *testing.T) {
	want := map[string]struct {
		status Status
		layer  Layer
		title  string
	}{
		"shop.example":         {Fine, 0, ""},
		"busy.example":         {Warn, HTTP, "takes 2."},
		"far.example":          {Warn, TCP, "A round trip to the target takes 3"},
		"lossy.example":        {Warn, Path, "Packets are lost on the way"},
		"half.example":         {Warn, TCP, "IPv6 is broken here, and IPv4 works"},
		"missing.example":      {Broken, DNS, "does not exist"},
		"blocked.example":      {Broken, DNS, "as DNS blockers do"},
		"stopped.example:8080": {Broken, TCP, "nothing listens on port 8080"},
		"firewall.example":     {Broken, TCP, "the packets are dropped"},
		"expired.example":      {Broken, TLS, "expired 3 days ago"},
		"hotel.example":        {Broken, TLS, "is for another name"},
		"tunnel.example":       {Broken, TLS, "never finishes"},
		"gateway.example":      {Broken, HTTP, "(502)"},
		"old.example":          {Broken, TLS, "only speaks TLS 1.0"},
	}
	for _, d := range probe.DemoTargets {
		w, ok := want[d.Address]
		if !ok {
			t.Errorf("no expectation for %s", d.Address)
			continue
		}
		_, j := demo(t, d.Address, nil)
		if j.Status != w.status {
			t.Errorf("%s: status %v, want %v (%s)", d.Address, j.Status, w.status, j.Summary)
		}
		if w.title == "" {
			if len(j.Findings) > 0 {
				t.Errorf("%s: a healthy target has findings: %+v", d.Address, j.Findings)
			}
			continue
		}
		if len(j.Findings) == 0 || j.Findings[0].Layer != w.layer || !strings.Contains(j.Findings[0].Title, w.title) {
			t.Errorf("%s: %+v, want %v: %q", d.Address, j.Findings, w.layer, w.title)
		}
		if os.Getenv("PLUMB_SHOW") != "" {
			fmt.Printf("\n### %s [%v] %s\n", d.Address, j.Status, j.Summary)
			for l, v := range j.Layers {
				fmt.Printf("  %-6s %-12s %-16s %-24s %s\n", Layer(l), v.Status, v.Headline, v.Note, v.Why)
			}
			for _, f := range j.Findings {
				fmt.Printf("  %v/%v: %s\n      %s\n", f.Status, f.Layer, f.Title, f.Detail)
			}
		}
	}
}

func hop(sent, got int, ms float64) report.Hop {
	d := time.Duration(ms * float64(time.Millisecond))
	h := report.Hop{Sent: sent, Got: got, Best: d, Last: d, Worst: d, Sum: d * time.Duration(got)}
	if got > 0 {
		h.Addrs = []report.HopAddr{{Addr: netip.AddrFrom4([4]byte{192, 0, 2, byte(ms*3) + 1}), Got: got}}
	}
	return h
}

// The classic traceroute mistakes: only loss that goes on to the target is
// loss.
func TestLoss(t *testing.T) {
	for name, c := range map[string]struct {
		hops []report.Hop
		from int
	}{
		"none":                           {[]report.Hop{hop(20, 20, 1), hop(20, 20, 5), hop(20, 20, 9)}, 0},
		"a silent hop":                   {[]report.Hop{hop(20, 20, 1), hop(20, 0, 0), hop(20, 20, 9)}, 0},
		"a hop that limits its answers":  {[]report.Hop{hop(20, 20, 1), hop(20, 6, 5), hop(20, 20, 9)}, 0},
		"one lost probe is chance":       {[]report.Hop{hop(20, 20, 1), hop(20, 20, 5), hop(20, 19, 9)}, 0},
		"loss from hop 2 on":             {[]report.Hop{hop(20, 20, 1), hop(20, 15, 5), hop(20, 0, 0), hop(20, 14, 9)}, 2},
		"it limits, and then loss":       {[]report.Hop{hop(20, 20, 1), hop(20, 8, 5), hop(20, 16, 7), hop(20, 16, 9)}, 3},
		"loss at home":                   {[]report.Hop{hop(20, 16, 1), hop(20, 15, 5), hop(20, 16, 9)}, 1},
		"a limiting hop before the loss": {[]report.Hop{hop(20, 20, 1), hop(20, 12, 5), hop(20, 17, 7), hop(20, 16, 9)}, 3},
		"only the last":                  {[]report.Hop{hop(20, 20, 1), hop(20, 20, 5), hop(20, 10, 9)}, 3},
	} {
		if from, _ := Loss(&report.Path{Hops: c.hops, Reached: true}); from != c.from {
			t.Errorf("%s: from hop %d, want %d", name, from, c.from)
		}
		if from, _ := Loss(&report.Path{Hops: c.hops}); from != 0 {
			t.Errorf("%s: loss was claimed without an answer from the target", name)
		}
	}
}

// A router that is slow to answer is not where the delay comes from.
func TestJump(t *testing.T) {
	p := &report.Path{Hops: []report.Hop{hop(5, 5, 2), hop(5, 5, 80), hop(5, 0, 0), hop(5, 5, 40), hop(5, 5, 42)}}
	if a, b, d := Jump(p); a != 1 || b != 2 && b != 4 || d != 38*time.Millisecond {
		t.Errorf("between %d and %d: %v", a, b, d)
	}
	if n, _ := HopNote(p, 1); !strings.Contains(n, "slow to answer") {
		t.Errorf("note %q", n)
	}
}

func TestLoop(t *testing.T) {
	a, b, c := hop(3, 3, 1), hop(3, 3, 2), hop(3, 3, 3)
	if n := loopAt(&report.Path{Hops: []report.Hop{a, b, c, b, c, b, c}}); n != 2 {
		t.Errorf("loop at %d", n)
	}
	if n := loopAt(&report.Path{Hops: []report.Hop{a, b, b, c}}); n != 0 {
		t.Errorf("a repeated hop is not a loop: %d", n)
	}
}

// Cases the demo does not show, made by changing a healthy report.
func TestCases(t *testing.T) {
	fail := func(outcome string) func(*report.Report) {
		return func(r *report.Report) {
			for i := range r.TCP.Attempts {
				r.TCP.Attempts[i].Outcome, r.TCP.Attempts[i].Info = outcome, nil
			}
			r.TCP.Chosen, r.TLS, r.HTTP, r.QUIC = -1, nil, nil, nil
		}
	}
	and := func(fs ...func(*report.Report)) func(*report.Report) {
		return func(r *report.Report) {
			for _, f := range fs {
				f(r)
			}
		}
	}
	noName := func(failure string, rcode int, last dns.Result) func(*report.Report) {
		return func(r *report.Report) {
			r.DNS.Addrs, r.DNS.Failure, r.DNS.Err = nil, failure, "no such host"
			for i := range r.DNS.Answers {
				r.DNS.Answers[i].Rcode, r.DNS.Answers[i].Records = rcode, nil
			}
			r.DNS.Walk[2].Result = last
			r.TCP, r.TLS, r.HTTP, r.QUIC, r.Path, r.MTU = nil, nil, nil, nil, nil, nil
		}
	}
	for name, c := range map[string]struct {
		change func(*report.Report)
		status Status
		says   string // in the first finding, or the summary when there is none
	}{
		"silent target, TCP works": {func(r *report.Report) { r.Path.Reached = false; r.Path.Hops = r.Path.Hops[:5] }, Fine, "works"},
		"no hop answers":           {func(r *report.Report) { r.Path = &report.Path{Rounds: 3} }, Fine, "works"},
		"timeout, machine is up":   {fail(report.TimedOut), Broken, "The machine itself answers probes"},
		"timeout, nothing is up":   {and(fail(report.TimedOut), func(r *report.Report) { r.Path.Reached = false }), Broken, "Silence has two common causes"},
		"refused":                  {fail(report.Refused), Broken, "answered with a reset (RST)"},
		"unreachable":              {fail(report.Unreachable), Broken, "cannot be reached"},
		"a router forbids": {and(fail(report.Unreachable), func(r *report.Report) {
			r.Path.Reached, r.Path.Blocked = false, "forbidden by a firewall"
		}), Broken, "sent the packets back: forbidden by a firewall"},
		"no IPv6 here": {func(r *report.Report) {
			r.TCP.Attempts[0].Outcome, r.TCP.Chosen = report.NoRoute, 1
		}, Fine, "works"},
		"only IPv6, and none here": {and(func(r *report.Report) { r.TCP.Attempts = r.TCP.Attempts[:1] }, fail(report.NoRoute)), Broken, "this machine has no IPv6"},
		"offline": {and(fail(report.NoRoute), func(r *report.Report) {
			r.Local = &report.Local{Routes: []report.Route{{Dest: netip.MustParseAddr(`192.0.2.1`), Err: "network is unreachable"}}}
		}), Broken, "not on a network"},
		"NXDOMAIN":              {noName("notfound", dns.NXDomain, dns.NoName), Broken, "does not exist"},
		"NODATA":                {noName("notfound", dns.NoError, dns.NoData), Broken, "exists, but has no address"},
		"SERVFAIL":              {noName("error", dns.ServFail, dns.Silent), Broken, "failed to look"},
		"resolver silent":       {noName("timeout", 0, dns.Found), Broken, "another resolver would help"},
		"resolver wrong":        {noName("notfound", dns.NXDomain, dns.Found), Broken, "but the name exists"},
		"split DNS":             {func(r *report.Report) { r.DNS.Addrs = []netip.Addr{netip.MustParseAddr("10.1.2.3")} }, Warn, "a private address"},
		"hosts file":            {func(r *report.Report) { r.Local.Hosts = []netip.Addr{netip.MustParseAddr("10.0.0.1")} }, Warn, "/etc/hosts"},
		"port 53 is taken over": {func(r *report.Report) { r.DNS.Walk = r.DNS.Walk[2:]; r.DNS.Walk[0].Zone = "." }, Warn, "answers DNS questions meant for others"},
		"the walk cannot start": {func(r *report.Report) { r.DNS.Walk = r.DNS.Walk[:1]; r.DNS.Walk[0].Result = dns.Silent }, Fine, "works"},
		"holders are silent":    {func(r *report.Report) { r.DNS.Walk[2].Result = dns.Silent }, Warn, "do not answer well"},
		"expiring":              {func(r *report.Report) { r.TLS.Chain[0].NotAfter = t0.Add(50 * time.Hour) }, Warn, "expires in 2 days"},
		"interception":          {func(r *report.Report) { r.TLS.Chain[0].Issuer = "Zscaler Intermediate Root CA" }, Warn, "opens the encryption"},
		"first packet lost":     {func(r *report.Report) { r.TCP.Attempts[0].Time = 1040 * time.Millisecond }, Warn, "first packet"},
		"weak Wi-Fi":            {func(r *report.Report) { r.Path.Hops[0].Sum *= 30 }, Warn, "begins at home"},
		"QUIC blocked":          {func(r *report.Report) { r.QUIC.Answered = false }, Warn, "QUIC does not get through"},
		"sign in":               {func(r *report.Report) { r.HTTP.Hops[0].Status = 401 }, Warn, "sign in"},
		"404":                   {func(r *report.Report) { r.HTTP.Hops[0].Status = 404 }, Warn, "no such page"},
		"500":                   {func(r *report.Report) { r.HTTP.Hops[0].Status = 500 }, Broken, "(500)"},
		"521":                   {func(r *report.Report) { r.HTTP.Hops[0].Status = 521 }, Broken, "Cloudflare"},
		"no response":           {func(r *report.Report) { r.HTTP.Hops[0] = report.Exchange{Failure: "timeout", Err: "no answer in time"} }, Broken, "does not answer"},
		"redirects in a circle": {func(r *report.Report) {
			r.HTTP.Hops[0].Status = 302
			r.HTTP.Stopped = "the redirects go round in a circle"
		}, Broken, "lead nowhere"},
		"nothing measured":  {func(r *report.Report) { *r = report.Report{Target: r.Target, Done: true} }, Unknown, "cannot be told"},
		"HTTP not measured": {func(r *report.Report) { r.HTTP = nil }, Unknown, "cannot be told"},
		"measuring":         {func(r *report.Report) { r.Done, r.TCP, r.TLS, r.HTTP, r.QUIC = false, nil, nil, nil, nil }, Pending, "Measuring"},
	} {
		_, j := demo(t, "shop.example", c.change)
		text := j.Summary
		if len(j.Findings) > 0 {
			text = j.Findings[0].Title + " " + j.Findings[0].Detail
		}
		if j.Status != c.status || !strings.Contains(text, c.says) {
			t.Errorf("%s: %v, %q\nwant %v, %q", name, j.Status, text, c.status, c.says)
		}
	}
}

// What is above a broken layer was not reached: it is not broken too.
func TestNotReached(t *testing.T) {
	_, j := demo(t, "missing.example", nil)
	for l := Path; l <= HTTP; l++ {
		if j.Layers[l].Status != NotReached {
			t.Errorf("%v is %v", l, j.Layers[l].Status)
		}
	}
	_, j = demo(t, "tcp://shop.example:5432", nil)
	if j.Status != Fine || j.Layers[TLS].Status != NotAsked || j.Layers[HTTP].Status != NotAsked {
		t.Errorf("%+v", j)
	}
}

// -4 with a name that has only IPv6 addresses: the DNS answer is fine, and
// the TCP layer says that there is nothing of the kind asked for.
func TestOnlyOneFamily(t *testing.T) {
	v6 := []netip.Addr{netip.MustParseAddr("2001:db8::1")}
	_, j := demo(t, "shop.example", func(r *report.Report) {
		r.Only, r.DNS.Addrs = 4, v6
		r.Path, r.TCP, r.TLS, r.HTTP, r.QUIC, r.MTU = nil, nil, nil, nil, nil, nil
	})
	if j.Layers[DNS].Status != Fine || j.Layers[TCP].Status != Broken || j.Layers[TCP].Headline != "no IPv4" ||
		j.Layers[Path].Status != NotReached || j.Layers[TLS].Status != NotReached || j.Status != Broken {
		t.Errorf("%+v", j.Layers)
	}
	if len(j.Findings) == 0 || !strings.Contains(j.Findings[0].Title, "no IPv4 address, and -4") {
		t.Errorf("%+v", j.Findings)
	}
	// With addresses of both kinds, DNS says which are used.
	_, j = demo(t, "shop.example", func(r *report.Report) { r.Only = 6 })
	if !strings.Contains(j.Layers[DNS].Why, "Only the IPv6 ones are used (-6).") || j.Layers[TCP].Status != Fine {
		t.Errorf("%+v", j.Layers[DNS])
	}
	// A recording may say anything.
	_, j = demo(t, "shop.example", func(r *report.Report) { r.Only = 5 })
	if strings.Contains(j.Layers[DNS].Why, "Only") {
		t.Errorf("only 5: %+v", j.Layers[DNS])
	}
}

// What a wrong address does is not explained: its cause is.
func TestOneCauseOneFinding(t *testing.T) {
	_, j := demo(t, "blocked.example", nil)
	if len(j.Findings) != 1 || j.Layers[TCP].Status != NotReached || j.Layers[Path].Status != NotReached {
		t.Errorf("%+v", j)
	}
}

// A VPN is named beside a problem, and not when all is well.
func TestVPNIsNamedOnlyWithAProblem(t *testing.T) {
	vpn := func(r *report.Report) { r.Local.Routes[0].Tunnel, r.Local.Routes[1].Tunnel = true, true }
	if _, j := demo(t, "shop.example", vpn); len(j.Findings) != 0 {
		t.Errorf("%+v", j.Findings)
	}
	_, j := demo(t, "expired.example", vpn)
	if n := len(j.Findings); n != 2 || !strings.Contains(j.Findings[1].Title, "VPN") {
		t.Errorf("%+v", j.Findings)
	}
}

func TestLoadVerdict(t *testing.T) {
	l := report.Load{Idle: 20 * time.Millisecond, Loaded: 220 * time.Millisecond, Bytes: 50e6, Took: 10 * time.Second}
	if s, title, detail := JudgeLoad(&l); s != Warn || !strings.Contains(title, "200 ms") || !strings.Contains(detail, "40.0 Mbit/s") {
		t.Errorf("%v %q %q", s, title, detail)
	}
	l.Loaded = 25 * time.Millisecond
	if s, _, detail := JudgeLoad(&l); s != Fine || !strings.Contains(detail, "only if") {
		t.Errorf("%v %q", s, detail)
	}
}

func TestWords(t *testing.T) {
	for d, want := range map[time.Duration]string{420 * time.Microsecond: "0.42 ms", 8100 * time.Microsecond: "8.1 ms", 46 * time.Millisecond: "46 ms", 1234 * time.Millisecond: "1.23 s", 12 * time.Second: "12 s"} {
		if got := Ms(d); got != want {
			t.Errorf("Ms(%v) = %q, want %q", d, got, want)
		}
	}
	if got := plural(2, "address") + plural(1, "hop") + plural(3, "hop"); got != "2 addresses1 hop3 hops" {
		t.Error(got)
	}
}

// Any report, however odd, is judged without panicking: recordings are
// files, and files can hold anything.
func FuzzJudge(f *testing.F) {
	for _, d := range probe.DemoTargets {
		r, _ := demo(f, d.Address, nil)
		b, _ := json.Marshal(r)
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var r report.Report
		if json.Unmarshal(b, &r) != nil {
			return
		}
		j := Judge(&r, t0)
		if r.Path != nil {
			for i := range r.Path.Hops {
				HopNote(r.Path, i)
			}
		}
		if j.Summary == "" {
			t.Fatal("no summary")
		}
	})
}
