package probe

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/dns"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// keptHeaders are the response headers worth explaining. Cookies, and
// anything else that may be secret, are not read.
var keptHeaders = []string{
	"Server", "Via", "Content-Type", "Content-Encoding", "Content-Length", "Transfer-Encoding", "Cache-Control", "Age", "X-Cache", "X-Cache-Status",
	"Cf-Ray", "Cf-Cache-Status", "X-Amz-Cf-Pop", "X-Served-By", "X-Vercel-Id", "X-Nf-Request-Id", "Fly-Request-Id", "X-Akamai-Transformed", "X-Azure-Ref", "X-Varnish",
	"Strict-Transport-Security", "Alt-Svc", "Retry-After", "Location", "Www-Authenticate", "X-Powered-By", "Date",
}

// request asks for the target's page and follows its redirects. Each
// request gets a connection of its own, verified as usual, so that its
// phases can be timed.
func (l *Live) request(ctx context.Context, t target.Target, to netip.Addr, lookup time.Duration) *report.HTTP {
	out := &report.HTTP{}
	u, err := url.Parse(t.URL())
	if err != nil {
		out.Stopped = "not a URL that can be requested"
		return out
	}
	for {
		e, next := l.get(ctx, u, to)
		if len(out.Hops) == 0 {
			e.Phases.DNS = lookup
		}
		out.Hops = append(out.Hops, e)
		if next == "" {
			return out
		}
		n, err := u.Parse(next)
		switch {
		case err != nil || n.Host == "" || n.Scheme != "http" && n.Scheme != "https":
			out.Stopped = "the redirect does not lead to a web address"
			return out
		case len(out.Hops) > maxRedirects:
			out.Stopped = "too many redirects"
			return out
		}
		for _, h := range out.Hops {
			if h.URL == shown(n) && n.RawQuery == "" {
				out.Stopped = "the redirects go round in a circle"
				return out
			}
		}
		// A public page must not send plumb to an address inside the
		// user's network.
		if !strings.EqualFold(n.Host, u.Host) {
			to = netip.Addr{}
		}
		n.User = nil
		if !to.IsValid() {
			lctx, cancel := context.WithTimeout(ctx, lookupTimeout)
			addrs, err := l.systemLookup(lctx, n.Hostname())
			if a, perr := netip.ParseAddr(n.Hostname()); perr == nil {
				addrs, err = []netip.Addr{a.Unmap()}, nil
			}
			cancel()
			if err != nil || len(addrs) == 0 {
				out.Stopped = "the redirect leads to " + n.Hostname() + ", whose address was not found"
				return out
			}
			if addrs = Only(addrs, l.Only); len(addrs) == 0 {
				out.Stopped = fmt.Sprintf("the redirect leads to %s, which has no IPv%d address (-%d)", n.Hostname(), l.Only, l.Only)
				return out
			}
			to = addrs[0]
			if from, _ := netip.ParseAddr(hostOf(out.Hops[0].Addr)); dns.Public(from) && !dns.Public(to) {
				out.Stopped = "the redirect leads to " + n.Hostname() + " (" + to.String() + "), inside a private network"
				return out
			}
		}
		u = n
	}
}

func hostOf(addr string) string {
	h, _, _ := net.SplitHostPort(addr)
	return h
}

// shown is u without what may be secret.
func shown(u *url.URL) string {
	s := u.Scheme + "://" + u.Host + u.EscapedPath()
	if u.RawQuery != "" {
		s += "?…"
	}
	return s
}

// get makes one request to u at the address to, and returns where a
// redirect leads.
func (l *Live) get(ctx context.Context, u *url.URL, to netip.Addr) (e report.Exchange, next string) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	e.URL = shown(u)
	port := u.Port()
	if port == "" {
		if port = "80"; u.Scheme == "https" {
			port = "443"
		}
	}
	var mu sync.Mutex // the transport may still trace when Do has returned
	var conn, connected, secure, secured, wrote, first time.Time
	mark := func(t *time.Time) { mu.Lock(); *t = time.Now(); mu.Unlock() }
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		ConnectStart:         func(_, _ string) { mark(&conn) },
		ConnectDone:          func(_, _ string, _ error) { mark(&connected) },
		TLSHandshakeStart:    func() { mark(&secure) },
		TLSHandshakeDone:     func(tls.ConnectionState, error) { mark(&secured) },
		WroteRequest:         func(httptrace.WroteRequestInfo) { mark(&wrote) },
		GotFirstResponseByte: func() { mark(&first) },
	})
	tr := &http.Transport{
		Proxy: nil, // directly: what a proxy does is not the path's doing
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: l.wait(connectTimeout)}).DialContext(ctx, "tcp", net.JoinHostPort(to.String(), port))
		},
		TLSClientConfig:        &tls.Config{RootCAs: l.roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    l.wait(handshakeTimeout),
		ForceAttemptHTTP2:      true,
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	defer tr.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		e.Failure, e.Err = "error", cause(err)
		return e, ""
	}
	req.Header.Set("User-Agent", l.UserAgent)
	req.Header.Set("Accept", "*/*")
	e.Addr = net.JoinHostPort(to.String(), port)
	start := time.Now()
	resp, err := tr.RoundTrip(req) // not a Client: no cookies, no redirects of its own
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		between := func(a, b time.Time) time.Duration {
			if a.IsZero() || b.Before(a) {
				return 0
			}
			return b.Sub(a)
		}
		e.Phases.TCP, e.Phases.TLS, e.Phases.Wait = between(conn, connected), between(secure, secured), between(wrote, first)
		if e.Bytes > 0 {
			e.Phases.Download = between(first, time.Now())
		}
		l.trace("http "+e.URL, start, e.Err)
	}()
	if err != nil {
		e.Failure, e.Err = "error", cause(err)
		var ce *tls.CertificateVerificationError
		switch outcome(err) {
		case report.TimedOut:
			e.Failure = "timeout"
		case report.Reset:
			e.Failure = "closed"
		}
		if errors.As(err, &ce) {
			e.Failure, e.Err = "tls", strings.TrimPrefix(ce.Err.Error(), "x509: ")
		} else if e.Err == "the server closed the connection" {
			e.Failure = "closed"
		}
		return e, ""
	}
	defer resp.Body.Close()
	e.Proto, e.Status = resp.Proto, resp.StatusCode
	for _, k := range keptHeaders {
		v := strings.Join(resp.Header.Values(k), ", ")
		if v == "" {
			continue
		}
		switch k {
		case "Location":
			if lu, err := u.Parse(v); err == nil {
				v = shown(lu)
			} else {
				v, _, _ = strings.Cut(v, "?")
			}
		case "Www-Authenticate": // the scheme; the rest may name realms
			v, _, _ = strings.Cut(v, " ")
		}
		e.Headers = append(e.Headers, report.Header{Name: k, Value: v})
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
	e.Bytes, e.Cut = n, n == maxBody
	if err != nil && n < maxBody {
		e.Err = "the body stopped: " + cause(err)
	}
	switch resp.StatusCode {
	case 301, 302, 303, 307, 308:
		next = resp.Header.Get("Location")
	}
	return e, next
}
