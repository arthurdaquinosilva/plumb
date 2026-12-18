package probe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/dns"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// local is a Live that resolves every name to this machine and asks no one.
func local(addrs ...string) *Live {
	return &Live{
		UserAgent: "plumb/test", NoPath: true, timeout: 400 * time.Millisecond,
		resolver: []netip.AddrPort{},
		lookup: func(_ context.Context, name string) ([]netip.Addr, error) {
			if strings.HasPrefix(name, "missing.") {
				return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
			}
			if strings.HasPrefix(name, "six.") {
				return []netip.Addr{netip.MustParseAddr("::1")}, nil
			}
			if len(addrs) == 0 {
				return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
			}
			var out []netip.Addr
			for _, a := range addrs {
				out = append(out, netip.MustParseAddr(a))
			}
			return out, nil
		},
		walker: &dns.Walker{},
	}
}

func parse(t *testing.T, s string) target.Target {
	t.Helper()
	tg, err := target.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

func port(a net.Addr) string { _, p, _ := net.SplitHostPort(a.String()); return p }

// authority makes certificates for tests.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func sign(t *testing.T, tmpl *x509.Certificate, by *authority) *authority {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl.SerialNumber = big.NewInt(time.Now().UnixNano())
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-time.Hour)
	}
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(90 * 24 * time.Hour)
	}
	tmpl.BasicConstraintsValid = true
	parent, signer := tmpl, key
	if by != nil {
		parent, signer = by.cert, by.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &authority{c, key}
}

func ca(t *testing.T, name string, by *authority) *authority {
	return sign(t, &x509.Certificate{Subject: pkix.Name{CommonName: name}, IsCA: true, KeyUsage: x509.KeyUsageCertSign}, by)
}

func leaf(t *testing.T, by *authority, f func(*x509.Certificate)) *authority {
	c := &x509.Certificate{Subject: pkix.Name{CommonName: "shop.example"}, DNSNames: []string{"shop.example"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if f != nil {
		f(c)
	}
	return sign(t, c, by)
}

// serveTLS answers every request with "hello" and returns the port and how
// many requests came.
func serveTLS(t *testing.T, cfg *tls.Config, chain ...*authority) (string, func() int) {
	t.Helper()
	var mu sync.Mutex
	n := 0
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		n++
		mu.Unlock()
		w.Write([]byte("hello"))
	}))
	s.Config.ErrorLog = quiet
	s.EnableHTTP2 = true
	if cfg == nil {
		cfg = &tls.Config{}
	}
	c := tls.Certificate{PrivateKey: chain[0].key}
	for _, a := range chain {
		c.Certificate = append(c.Certificate, a.cert.Raw)
	}
	cfg.Certificates = []tls.Certificate{c}
	s.TLS = cfg
	s.StartTLS()
	t.Cleanup(s.Close)
	return port(s.Listener.Addr()), func() int { mu.Lock(); defer mu.Unlock(); return n }
}

func TestCertificates(t *testing.T) {
	root := ca(t, "Test Root", nil)
	middle := ca(t, "Test Intermediate", root)
	pool := x509.NewCertPool()
	pool.AddCert(root.cert)
	other := ca(t, "Unknown Root", nil)
	for name, c := range map[string]struct {
		chain []*authority
		want  string
	}{
		"good": {[]*authority{leaf(t, middle, nil), middle}, ""},
		"expired": {[]*authority{leaf(t, middle, func(c *x509.Certificate) {
			c.NotBefore = time.Now().Add(-48 * time.Hour)
			c.NotAfter = time.Now().Add(-time.Hour)
		}), middle}, report.CertExpired},
		"future":     {[]*authority{leaf(t, middle, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Hour) }), middle}, report.CertNotYet},
		"wrong name": {[]*authority{leaf(t, middle, func(c *x509.Certificate) { c.DNSNames = []string{"other.example"} }), middle}, report.CertWrongName},
		"self":       {[]*authority{leaf(t, nil, nil)}, report.CertSelf},
		"unknown":    {[]*authority{leaf(t, other, nil), other}, report.CertUnknown},
		"incomplete": {[]*authority{leaf(t, middle, func(c *x509.Certificate) { c.IssuingCertificateURL = []string{"http://x/ca"} })}, report.CertMissing},
	} {
		t.Run(name, func(t *testing.T) {
			p, requests := serveTLS(t, nil, c.chain...)
			l := local()
			l.roots = pool
			r := l.Once(context.Background(), parse(t, "https://shop.example:"+p))
			if r.TLS == nil || r.TLS.Failure != "" || r.TLS.Problem != c.want {
				t.Fatalf("TLS %+v, want problem %q", r.TLS, c.want)
			}
			if c.want == "" {
				if r.TLS.Trusted != "Test Root" || r.TLS.ALPN != "h2" || r.HTTP == nil || r.HTTP.Hops[0].Status != 200 || r.HTTP.Hops[0].Proto != "HTTP/2.0" || r.HTTP.Hops[0].Bytes != 5 {
					t.Errorf("TLS %+v, HTTP %+v", r.TLS, r.HTTP)
				}
				return
			}
			if r.HTTP != nil || requests() > 0 {
				t.Errorf("a request was sent over a connection that did not verify: %+v", r.HTTP)
			}
		})
	}
}

func TestOnlyOldTLS(t *testing.T) {
	p, _ := serveTLS(t, &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11}, leaf(t, nil, nil))
	r := local().Once(context.Background(), parse(t, "https://shop.example:"+p))
	if r.TLS.Failure != "alert" || r.TLS.OnlyOld != "TLS 1.1" {
		t.Errorf("%+v", r.TLS)
	}
}

// listen runs handle for each connection.
func listen(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go handle(c)
		}
	}()
	return port(l.Addr())
}

func TestTLSFailures(t *testing.T) {
	for name, c := range map[string]struct {
		handle func(net.Conn)
		want   string
	}{
		"silent":  {func(c net.Conn) { time.Sleep(2 * time.Second); c.Close() }, "timeout"},
		"closed":  {func(c net.Conn) { c.Read(make([]byte, 4096)); c.Close() }, "closed"},
		"not tls": {func(c net.Conn) { c.Write([]byte("220 mail.example ESMTP\r\n")); time.Sleep(time.Second); c.Close() }, "nottls"},
	} {
		t.Run(name, func(t *testing.T) {
			r := local().Once(context.Background(), parse(t, "https://shop.example:"+listen(t, c.handle)))
			if r.TLS == nil || r.TLS.Failure != c.want || r.HTTP != nil {
				t.Errorf("%+v", r.TLS)
			}
		})
	}
}

func TestTCPRefused(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	p := port(l.Addr())
	l.Close()
	r := local().Once(context.Background(), parse(t, "tcp://shop.example:"+p))
	if a := r.TCP.Attempts[0]; a.Outcome != report.Refused || r.TCP.Chosen != -1 || !r.Done {
		t.Errorf("%+v", r.TCP)
	}
}

func TestTCPInfo(t *testing.T) {
	p := listen(t, func(c net.Conn) { time.Sleep(time.Second); c.Close() })
	r := local().Once(context.Background(), parse(t, "tcp://shop.example:"+p))
	a := r.TCP.Attempts[0]
	if a.Outcome != report.Connected || a.Info == nil || a.Info.MSS < 500 || a.Info.Cwnd < a.Info.MSS {
		t.Errorf("%+v %+v", a, a.Info)
	}
	if r.TLS != nil || r.HTTP != nil {
		t.Error("a TCP-only address went further than TCP")
	}
}

// One family works and the other does not: both are reported.
func TestFamiliesSideBySide(t *testing.T) {
	p := listen(t, func(c net.Conn) { c.Close() }) // on 127.0.0.1 only
	r := local("::1", "127.0.0.1").Once(context.Background(), parse(t, "tcp://shop.example:"+p))
	if a := r.TCP.Attempts; a[0].Outcome != report.Refused || a[1].Outcome != report.Connected || r.TCP.Chosen != 1 {
		t.Errorf("%+v", r.TCP)
	}
}

// -4 and -6 keep the whole DNS answer but connect over one family only, and
// a name with none of that family is not connected to at all.
func TestOnlyOneFamily(t *testing.T) {
	p := listen(t, func(c net.Conn) { c.Close() }) // on 127.0.0.1 only
	for _, c := range []struct {
		only  int
		addrs []string
		want  string // the addresses tried, or "" for none
	}{
		{4, []string{"::1", "127.0.0.1"}, "127.0.0.1"},
		{6, []string{"::1", "127.0.0.1"}, "::1"},
		{4, []string{"::1"}, ""},
		{0, []string{"::1", "127.0.0.1"}, "::1 127.0.0.1"},
	} {
		l := local(c.addrs...)
		l.Only = c.only
		r := l.Once(context.Background(), parse(t, "tcp://shop.example:"+p))
		if r.Only != c.only || len(r.DNS.Addrs) != len(c.addrs) || !r.Done {
			t.Errorf("-%d %v: only %d, DNS %v", c.only, c.addrs, r.Only, r.DNS.Addrs)
		}
		var tried []string
		if r.TCP != nil {
			for _, a := range r.TCP.Attempts {
				tried = append(tried, a.Addr.Addr().String())
			}
		}
		if got := strings.Join(tried, " "); got != c.want {
			t.Errorf("-%d %v: tried %q, want %q", c.only, c.addrs, got, c.want)
		}
	}
}

func TestNameNotFound(t *testing.T) {
	r := local().Once(context.Background(), parse(t, "missing.example"))
	if r.DNS.Failure != "notfound" || r.TCP != nil || !r.Done {
		t.Errorf("%+v", r.DNS)
	}
}

func TestRedirects(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
			t.Error("credentials were sent")
		}
		w.Header().Set("Set-Cookie", "session=hunter2")
		switch r.URL.Path {
		case "/":
			http.Redirect(w, r, "/next?token=hunter2", http.StatusFound)
		case "/next":
			w.Header().Set("Server", "demo")
			w.Write([]byte(strings.Repeat("x", 1000)))
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/deep":
			http.Redirect(w, r, "/deep?"+r.URL.RawQuery+"x", http.StatusFound)
		case "/ftp":
			w.Header().Set("Location", "ftp://x/")
			w.WriteHeader(http.StatusFound)
		case "/gone":
			http.Redirect(w, r, "http://missing.example/", http.StatusFound)
		case "/six":
			http.Redirect(w, r, "http://six.example/", http.StatusFound)
		}
	}))
	defer s.Close()
	base := "http://shop.example:" + port(s.Listener.Addr())
	get := func(path string) *report.HTTP {
		return local().Once(context.Background(), parse(t, base+path)).HTTP
	}
	h := get("/")
	if len(h.Hops) != 2 || h.Hops[1].Status != 200 || h.Hops[1].Bytes != 1000 || h.Hops[1].Get("Server") != "demo" {
		t.Errorf("%+v", h)
	}
	for _, e := range h.Hops {
		for _, x := range e.Headers {
			if strings.Contains(x.Value, "hunter2") {
				t.Errorf("kept a secret: %+v", x)
			}
		}
		if strings.Contains(e.URL, "hunter2") {
			t.Errorf("kept a secret: %s", e.URL)
		}
	}
	for path, want := range map[string]string{"/loop": "circle", "/deep": "too many", "/ftp": "web address", "/gone": "not found"} {
		if h := get(path); !strings.Contains(h.Stopped, want) {
			t.Errorf("%s: %+v", path, h)
		}
	}
	// Under -4, a redirect to a name with only IPv6 addresses stops there.
	four := local()
	four.Only = 4
	if h := four.Once(context.Background(), parse(t, base+"/six")).HTTP; h == nil || !strings.Contains(h.Stopped, "no IPv4 address (-4)") {
		t.Errorf("-4 followed a redirect to IPv6: %+v", h)
	}
}

func TestWatchRepeatsAndStops(t *testing.T) {
	p := listen(t, func(c net.Conn) { c.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	again := make(chan struct{}, 1)
	var last report.Report
	done := make(chan struct{})
	go func() {
		defer close(done)
		l := local()
		l.Interval = time.Hour
		l.Watch(ctx, parse(t, "tcp://shop.example:"+p), again, func(r report.Report) {
			if last = r; r.Done && r.Check == 1 {
				again <- struct{}{}
			}
			if r.Done && r.Check == 2 {
				cancel()
			}
		})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Watch did not end")
	}
	if last.Check != 2 {
		t.Errorf("ended at check %d", last.Check)
	}
}

// The path to this machine is one hop: this works without root anywhere.
func TestPathToLoopback(t *testing.T) {
	for _, a := range []string{"127.0.0.1", "::1"} {
		if a == "::1" && routeTo(netip.MustParseAddr(a)).Err != "" {
			continue
		}
		l := local(a)
		l.NoPath = false
		r := l.Once(context.Background(), parse(t, "tcp://shop.example:1"))
		if p := r.Path; p == nil || !p.Reached || len(p.Hops) != 1 || p.Hops[0].Got != onceRounds || p.Hops[0].Addrs[0].Addr.String() != a {
			t.Errorf("%s: %+v", a, p)
		}
		if r.MTU == nil || r.MTU.Path == 0 {
			t.Errorf("%s: %+v", a, r.MTU)
		}
	}
}

func TestLoad(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(make([]byte, 1<<20))
	}))
	defer s.Close()
	var last report.Load
	local().Load(context.Background(), parse(t, "http://shop.example:"+port(s.Listener.Addr())), func(l report.Load) { last = l })
	if last.Running || last.Err != "" || last.Bytes < 10<<20 || last.Bytes > loadRequests<<20 || last.Idle == 0 {
		t.Errorf("%+v", last)
	}
}

func TestSearchMTU(t *testing.T) {
	link := func(limit int, tells bool) func(int) answer {
		return func(size int) answer {
			switch {
			case size <= limit:
				return answer{kind: arrived}
			case tells:
				return answer{kind: tooBig, mtu: limit, from: netip.MustParseAddr("192.0.2.1")}
			}
			return answer{kind: silent}
		}
	}
	m := report.MTU{Link: 1500}
	searchMTU(context.Background(), &m, 576, true, link(1500, true))
	if m.Path != 1500 || m.Limit != 0 {
		t.Errorf("whole: %+v", m)
	}
	m = report.MTU{Link: 1500}
	searchMTU(context.Background(), &m, 576, true, link(1400, true))
	if m.Path != 1400 || m.Limit != 1400 || m.By != "192.0.2.1" {
		t.Errorf("told: %+v", m)
	}
	m = report.MTU{Link: 1500}
	searchMTU(context.Background(), &m, 576, true, link(1400, false))
	if m.Path < 1390 || m.Path > 1400 || m.Limit != 0 || m.TooBig <= 1400 {
		t.Errorf("black hole: %+v", m)
	}
	m = report.MTU{Link: 1500}
	searchMTU(context.Background(), &m, 576, false, link(0, false))
	if m.Unknown == "" {
		t.Errorf("mute: %+v", m)
	}
}

func TestQUICVersions(t *testing.T) {
	ids := []byte("abcdefghABCDEFGH")
	b := append([]byte{0x80, 0, 0, 0, 0, 8}, "ABCDEFGH"...)
	b = append(append(b, 8), "abcdefgh"...)
	b = append(b, 0, 0, 0, 1, 0x1a, 0x2a, 0x3a, 0x4a, 0xff, 0, 0, 29, 9)
	if v, ok := parseVersions(b, ids); !ok || strings.Join(v, " ") != "v1 draft-29" {
		t.Errorf("%v %v", v, ok)
	}
	if _, ok := parseVersions(b, []byte("ABCDEFGHabcdefgh")); ok {
		t.Error("an answer to other IDs was believed")
	}
}

func FuzzQUICVersions(f *testing.F) {
	f.Add([]byte{0x80, 0, 0, 0, 0, 8}, []byte("abcdefghABCDEFGH"))
	f.Fuzz(func(t *testing.T, b, ids []byte) {
		if len(ids) == 16 {
			parseVersions(b, ids)
		}
	})
}
