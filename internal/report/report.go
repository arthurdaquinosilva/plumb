// Package report holds what plumb measured: plain data, without judgement
// (package explain) or drawing (package ui). Recordings are reports as JSON,
// so a field's JSON name is part of a file format.
//
// A Report that was handed out is never changed: its layers are replaced,
// not edited.
package report

import (
	"encoding/json"
	"net/netip"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/clean"
	"github.com/arthurdaquinosilva/plumb/internal/dns"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// Report is everything known about the way to a target at one moment. A
// layer is nil until it was measured.
type Report struct {
	Target target.Target `json:"target"`
	Time   time.Time     `json:"time"`
	Check  int           `json:"check"`          // how many times the layers were measured, this one included
	Done   bool          `json:"done,omitempty"` // this check is complete; the path goes on
	// Only is 4 or 6 when only that kind of address was used (-4, -6): the
	// DNS answer is whole, the connections and the path use that kind only.
	Only  int    `json:"only,omitempty"`
	Local *Local `json:"local,omitempty"`
	DNS   *DNS   `json:"dns,omitempty"`
	Path  *Path  `json:"path,omitempty"`
	TCP   *TCP   `json:"tcp,omitempty"`
	TLS   *TLS   `json:"tls,omitempty"`
	HTTP  *HTTP  `json:"http,omitempty"`
	QUIC  *QUIC  `json:"quic,omitempty"`
	MTU   *MTU   `json:"mtu,omitempty"`
	Load  *Load  `json:"load,omitempty"`
}

// Local is this machine's side.
type Local struct {
	Routes    []Route  `json:"routes"` // to the target, or the default ones before its address is known
	Resolvers []string `json:"resolvers,omitempty"`
	Proxies   []string `json:"proxies,omitempty"` // configured for other programs: plumb connects directly
	// Hosts are the addresses /etc/hosts gives the name.
	Hosts []netip.Addr `json:"hosts,omitempty"`
	// Tunnels are interfaces that are up, carry routable addresses and
	// look like a VPN's, whether or not the route uses them.
	Tunnels []string `json:"tunnels,omitempty"`
	Links   int      `json:"links"` // interfaces, loopback aside, that are up and have a routable address
}

// Route is how this machine would send to Dest.
type Route struct {
	Dest    netip.Addr `json:"dest"`
	Default bool       `json:"default,omitempty"` // Dest stands for any address of its family
	Iface   string     `json:"iface,omitempty"`
	Source  netip.Addr `json:"source,omitzero"`
	Gateway string     `json:"gateway,omitempty"` // empty: on the same link
	Prefix  string     `json:"prefix,omitempty"`  // the routing table's entry that matched
	MTU     int        `json:"mtu,omitempty"`
	Tunnel  bool       `json:"tunnel,omitempty"`
	Err     string     `json:"err,omitempty"` // no route
}

// DNS is how the name became addresses.
type DNS struct {
	Literal bool          `json:"literal,omitempty"` // the target is an address: nothing to ask
	Addrs   []netip.Addr  `json:"addrs,omitempty"`   // from the system resolver, in its order
	Time    time.Duration `json:"time,omitempty"`
	Failure string        `json:"failure,omitempty"` // notfound, timeout, error
	Err     string        `json:"err,omitempty"`
	Answers []Answer      `json:"answers,omitempty"` // the same question, asked directly
	Walk    []dns.Step    `json:"walk,omitempty"`
	// WalkSkipped says why there is no walk.
	WalkSkipped string `json:"walk_skipped,omitempty"`
}

// Answer is what one resolver said to a question plumb sent itself.
type Answer struct {
	Server  string        `json:"server"`
	DoH     bool          `json:"doh,omitempty"`
	Type    uint16        `json:"type"`
	Rcode   int           `json:"rcode"`
	Records []dns.Record  `json:"records,omitempty"`
	Time    time.Duration `json:"time"`
	Err     string        `json:"err,omitempty"`
}

// Path is the routers on the way.
type Path struct {
	Dest    netip.Addr `json:"dest"`
	Method  string     `json:"method"`            // "ICMP echo", "UDP"
	Rounds  int        `json:"rounds"`            // times every hop was probed
	Hops    []Hop      `json:"hops"`              // Hops[i] is i+1 routers away
	Reached bool       `json:"reached,omitempty"` // the target itself answered a probe: it is the last hop
	Blocked string     `json:"blocked,omitempty"` // a router refused to forward, and said why
	Err     string     `json:"err,omitempty"`
}

// Hop is what answers at one distance.
type Hop struct {
	Addrs []HopAddr       `json:"addrs,omitempty"` // several when probes take several paths
	Sent  int             `json:"sent"`
	Got   int             `json:"got"`
	Last  time.Duration   `json:"last"`
	Best  time.Duration   `json:"best"`
	Worst time.Duration   `json:"worst"`
	Sum   time.Duration   `json:"sum"`
	Past  []time.Duration `json:"past,omitempty"` // the newest last; -1 is a lost probe
}

// HopAddr is an address that answered at a hop.
type HopAddr struct {
	Addr netip.Addr `json:"addr"`
	Name string     `json:"name,omitempty"`
	Got  int        `json:"got"`
}

// PastLen is how many probes of a hop are kept.
const PastLen = 60

// Avg is the mean delay of the probes answered.
func (h Hop) Avg() time.Duration {
	if h.Got == 0 {
		return 0
	}
	return h.Sum / time.Duration(h.Got)
}

// Loss is the part of the probes that were not answered, from 0 to 1.
func (h Hop) Loss() float64 {
	if h.Sent == 0 {
		return 0
	}
	return float64(h.Sent-h.Got) / float64(h.Sent)
}

// Outcomes of a TCP connection.
const (
	Connected   = "connected"
	Refused     = "refused"     // a RST: the machine is there, nothing listens
	TimedOut    = "timeout"     // silence: dropped somewhere, or no machine
	Unreachable = "unreachable" // a router or this machine's kernel said so (ICMP)
	NoRoute     = "noroute"     // this machine has no way to that address family
	Reset       = "reset"       // accepted, then closed at once
	Other       = "error"
)

// TCP is the connection attempts, to each address of the target.
type TCP struct {
	Attempts []Attempt `json:"attempts"`
	Chosen   int       `json:"chosen"`         // the one the layers above used, or -1
	More     int       `json:"more,omitempty"` // addresses not tried
}

// Attempt is one connection.
type Attempt struct {
	Addr    netip.AddrPort `json:"addr"`
	Outcome string         `json:"outcome"`
	Time    time.Duration  `json:"time"`
	Err     string         `json:"err,omitempty"`
	Info    *TCPInfo       `json:"info,omitempty"`
}

// TCPInfo is what the kernel knows about a connection of plumb's own.
type TCPInfo struct {
	RTT     time.Duration `json:"rtt"` // smoothed
	RTTVar  time.Duration `json:"rttvar"`
	MSS     int           `json:"mss"`
	Cwnd    int           `json:"cwnd"` // bytes
	Retrans int           `json:"retrans"`
}

// Problems of a certificate, the first that applies.
const (
	CertExpired   = "expired"
	CertNotYet    = "notyet"
	CertWrongName = "wrongname"
	CertSelf      = "selfsigned"
	CertUnknown   = "unknown"    // signed by an authority this machine does not trust
	CertMissing   = "incomplete" // the server left out an intermediate certificate
	CertOther     = "other"
)

// TLS is the handshake and the certificates.
type TLS struct {
	ServerName string        `json:"server_name"`
	Version    string        `json:"version,omitempty"`
	Cipher     string        `json:"cipher,omitempty"`
	Curve      string        `json:"curve,omitempty"`
	ALPN       string        `json:"alpn,omitempty"`
	Time       time.Duration `json:"time"`
	Chain      []Cert        `json:"chain,omitempty"`   // as sent, the target's own first
	Trusted    string        `json:"trusted,omitempty"` // the root that vouches for it
	Problem    string        `json:"problem,omitempty"`
	Detail     string        `json:"detail,omitempty"` // the verifier's words
	// Failure is why there was no handshake: alert, timeout, closed,
	// nottls, error.
	Failure string `json:"failure,omitempty"`
	Err     string `json:"err,omitempty"`
	// OnlyOld is the version the server does speak when it is older than
	// what plumb, and browsers, accept.
	OnlyOld string `json:"only_old,omitempty"`
}

// Cert is a certificate.
type Cert struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	Names     []string  `json:"names,omitempty"`
	MoreNames int       `json:"more_names,omitempty"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Key       string    `json:"key"`
	Signature string    `json:"signature"`
	CA        bool      `json:"ca,omitempty"`
	Self      bool      `json:"self,omitempty"` // signed by itself
}

// HTTP is the request, and those its redirects led to.
type HTTP struct {
	Hops    []Exchange `json:"hops,omitempty"`
	Stopped string     `json:"stopped,omitempty"` // why a redirect was not followed
}

// Exchange is one request and its response.
type Exchange struct {
	URL     string   `json:"url"` // without its query
	Addr    string   `json:"addr,omitempty"`
	Proto   string   `json:"proto,omitempty"`
	Status  int      `json:"status,omitempty"`
	Headers []Header `json:"headers,omitempty"` // a chosen few: never cookies
	Phases  Phases   `json:"phases"`
	Bytes   int64    `json:"bytes,omitempty"`   // read of the body
	Cut     bool     `json:"cut,omitempty"`     // there was more
	Failure string   `json:"failure,omitempty"` // timeout, closed, tls, error
	Err     string   `json:"err,omitempty"`
}

// Header is one response header.
type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// Get returns the first header called name, or "".
func (e Exchange) Get(name string) string {
	for _, h := range e.Headers {
		if h.Name == name {
			return h.Value
		}
	}
	return ""
}

// Phases is where the time of a request went, one after the other.
type Phases struct {
	DNS      time.Duration `json:"dns"`
	TCP      time.Duration `json:"tcp"`
	TLS      time.Duration `json:"tls"`
	Wait     time.Duration `json:"wait"` // from the request sent to the first byte back
	Download time.Duration `json:"download"`
}

// Total is all phases together.
func (p Phases) Total() time.Duration { return p.DNS + p.TCP + p.TLS + p.Wait + p.Download }

// QUIC is whether HTTP/3's transport answers.
type QUIC struct {
	Advertised string        `json:"advertised,omitempty"` // by what: "Alt-Svc", "HTTPS record"
	Answered   bool          `json:"answered,omitempty"`
	Versions   []string      `json:"versions,omitempty"`
	Time       time.Duration `json:"time,omitempty"`
	Err        string        `json:"err,omitempty"`
}

// MTU is the largest packet that gets to the target whole.
type MTU struct {
	Link     int    `json:"link"`              // this machine's interface
	Path     int    `json:"path,omitempty"`    // the largest answered; 0 is unknown
	Limit    int    `json:"limit,omitempty"`   // what a router said when it refused a larger one
	By       string `json:"by,omitempty"`      // that router
	TooBig   int    `json:"too_big,omitempty"` // the smallest that went unanswered, in silence
	Unknown  string `json:"unknown,omitempty"` // why it cannot be told
	TestedBy string `json:"tested_by,omitempty"`
}

// Load is delay while the line is busy (bufferbloat).
type Load struct {
	Running bool            `json:"running,omitempty"`
	Idle    time.Duration   `json:"idle"`   // the median connection time before
	Loaded  time.Duration   `json:"loaded"` // and during the download
	Bytes   int64           `json:"bytes"`
	Took    time.Duration   `json:"took"`
	Samples []time.Duration `json:"samples,omitempty"` // during; -1 did not connect
	Err     string          `json:"err,omitempty"`
}

// Rate is the download's speed in bytes per second.
func (l Load) Rate() float64 {
	if l.Took <= 0 {
		return 0
	}
	return float64(l.Bytes) / l.Took.Seconds()
}

// Clean is a copy of r that shares nothing with it, with every text in it
// safe to draw.
func (r Report) Clean() Report {
	var out Report
	if b, err := json.Marshal(r); err != nil || json.Unmarshal(b, &out) != nil {
		return Report{Target: r.Target, Time: r.Time} // cannot happen: a report is plain data
	}
	clean.All(&out)
	if t := out.TCP; t != nil && (t.Chosen < -1 || t.Chosen >= len(t.Attempts)) {
		t.Chosen = -1 // a recording may say anything
	}
	if out.Only != 4 && out.Only != 6 {
		out.Only = 0
	}
	return out
}
