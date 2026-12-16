// Package target reads the address the user gave: a name, an IP, host:port
// or a URL.
package target

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/net/idna"
)

// Target is the address to follow.
type Target struct {
	Host   string     `json:"host"`             // in ASCII (punycode), without a final dot
	IP     netip.Addr `json:"ip"`               // set when Host is an address
	Port   uint16     `json:"port"`             //
	Scheme string     `json:"scheme"`           // http, https, tls (no HTTP inside), or "" for TCP only
	Path   string     `json:"path,omitempty"`   // what to request; never drawn with its query
	Assume string     `json:"assume,omitempty"` // what was assumed, for the user to know
	// DroppedLogin says that the URL held a user name or password. plumb
	// neither sends nor keeps it.
	DroppedLogin bool `json:"dropped_login,omitempty"`
}

// Ports whose protocol is known well enough to speak it without being told.
var (
	tlsPorts  = []uint16{465, 636, 853, 989, 990, 993, 995, 5061, 5671, 6514, 8883}
	httpsPort = []uint16{443, 8443}
	httpPorts = []uint16{80, 3000, 5000, 8000, 8008, 8080, 8888}
)

// Parse reads s.
func Parse(s string) (Target, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return Target{}, errors.New("no address given")
	}
	if len(s) > 4096 {
		return Target{}, errors.New("the address is too long")
	}
	t := Target{Path: "/"}
	var host, port string
	if scheme, _, ok := strings.Cut(s, "://"); ok {
		u, err := url.Parse(s)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) { // its text quotes the URL, password included
				err = ue.Err
			}
			return t, fmt.Errorf("not a URL: %w", err)
		}
		switch t.Scheme = strings.ToLower(u.Scheme); t.Scheme {
		case "http", "https", "tls":
		case "tcp":
			t.Scheme = ""
		default:
			return t, fmt.Errorf("plumb follows http, https, tls and tcp addresses, not %q", scheme)
		}
		t.DroppedLogin = u.User != nil
		host, port = u.Hostname(), u.Port()
		if t.Scheme == "http" || t.Scheme == "https" {
			t.Path = u.RequestURI()
		}
		switch {
		case port != "":
		case t.Scheme == "http":
			port = "80"
		case t.Scheme == "":
			return t, errors.New("a tcp:// address needs a port, such as tcp://host:5432")
		default:
			port = "443"
		}
		if err := t.setPort(port); err != nil {
			return t, err
		}
	} else {
		if at := strings.LastIndexByte(s, '@'); at >= 0 {
			t.DroppedLogin, s = true, s[at+1:]
		}
		var path string
		if i := strings.IndexAny(s, "/?#"); i >= 0 { // example.com/page, as a browser takes it
			s, path = s[:i], s[i:]
		}
		host = s
		bare := strings.TrimSuffix(strings.TrimPrefix(s, "["), "]")
		if _, err := netip.ParseAddr(bare); err == nil && !strings.Contains(bare, "]") {
			host = bare
		} else if h, p, err := net.SplitHostPort(s); err == nil {
			host, port = h, p
		}
		if port == "" {
			t.Port, t.Scheme = 443, "https"
			t.Assume = "no port or scheme given: assumed https on port 443"
		} else {
			if err := t.setPort(port); err != nil {
				return t, err
			}
			switch {
			case slices.Contains(httpsPort, t.Port):
				t.Scheme = "https"
			case slices.Contains(tlsPorts, t.Port):
				t.Scheme = "tls"
			case slices.Contains(httpPorts, t.Port):
				t.Scheme = "http"
				if t.Port != 80 {
					t.Assume = fmt.Sprintf("assumed http on port %d: write https://%s for TLS", t.Port, s)
				}
			default:
				t.Assume = fmt.Sprintf("what port %d speaks is not known, so plumb stops at TCP: write https://, http:// or tls:// before the address to go on", t.Port)
			}
		}
		if path != "" {
			u, err := url.Parse("http://x" + path)
			if err != nil {
				return t, errors.New("not a valid path after the address")
			}
			t.Path = u.RequestURI()
		}
	}
	return t, t.setHost(host)
}

func (t *Target) setPort(p string) error {
	n, err := strconv.ParseUint(p, 10, 16)
	if err != nil || n == 0 {
		return fmt.Errorf("%q is not a port: they go from 1 to 65535", p)
	}
	t.Port = uint16(n)
	return nil
}

func (t *Target) setHost(h string) error {
	if a, err := netip.ParseAddr(h); err == nil {
		if strings.ContainsFunc(a.Zone(), func(r rune) bool { // an interface's name
			return !(r == '-' || r == '_' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
		}) {
			return fmt.Errorf("%q is not an interface, after the %% of an IPv6 address", a.Zone())
		}
		t.IP, t.Host = a.Unmap(), a.Unmap().String()
		return nil
	}
	h = strings.TrimSuffix(h, ".")
	ascii, err := idna.Lookup.ToASCII(h)
	if err != nil {
		// Names with underscores exist, though hosts should not use them.
		if ascii = strings.ToLower(h); strings.ContainsFunc(h, func(r rune) bool {
			return r > 0x7e || !(r == '-' || r == '_' || r == '.' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z')
		}) {
			return fmt.Errorf("%q is not a host name", h)
		}
	}
	if ascii == "" || len(ascii) > 253 {
		return fmt.Errorf("%q is not a host name", h)
	}
	for l := range strings.SplitSeq(ascii, ".") {
		if l == "" || len(l) > 63 {
			return fmt.Errorf("%q is not a host name: each part between dots has 1 to 63 characters", h)
		}
	}
	t.Host = ascii
	return nil
}

// HostPort is host:port, with brackets around an IPv6 address.
func (t Target) HostPort() string {
	return net.JoinHostPort(t.Host, strconv.Itoa(int(t.Port)))
}

// String is the target as the user would recognise it, without the path's
// query, which may hold secrets.
func (t Target) String() string {
	host := t.Host
	if t.IP.Is6() {
		host = "[" + host + "]"
	}
	switch {
	case t.Scheme == "https" && t.Port == 443, t.Scheme == "http" && t.Port == 80:
	case t.Host == "":
		return ""
	default:
		host = t.HostPort()
	}
	if t.Scheme == "" {
		return host
	}
	s := t.Scheme + "://" + escapeZone(host)
	if p, _, query := strings.Cut(t.Path, "?"); p != "/" || query {
		s += p
		if query {
			s += "?…"
		}
	}
	return s
}

// URL is the address to request.
func (t Target) URL() string {
	host := t.HostPort()
	if t.Scheme == "https" && t.Port == 443 || t.Scheme == "http" && t.Port == 80 {
		host = strings.TrimSuffix(host, ":"+strconv.Itoa(int(t.Port)))
	}
	return t.Scheme + "://" + escapeZone(host) + t.Path
}

// escapeZone writes the % before an IPv6 zone as URLs do (RFC 6874).
func escapeZone(host string) string { return strings.ReplaceAll(host, "%", "%25") }

// TLS reports whether the target speaks TLS.
func (t Target) TLS() bool { return t.Scheme == "https" || t.Scheme == "tls" }

// HTTP reports whether the target speaks HTTP.
func (t Target) HTTP() bool { return t.Scheme == "https" || t.Scheme == "http" }
