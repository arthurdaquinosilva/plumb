package dns

import (
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Server is a name server.
type Server struct {
	Name string
	Addr netip.Addr
}

// Roots are the root servers (https://www.iana.org/domains/root/servers).
// Their addresses change about once in ten years; each stands for many
// machines around the world (anycast).
var Roots = []Server{
	{"a.root-servers.net", netip.MustParseAddr("198.41.0.4")},
	{"b.root-servers.net", netip.MustParseAddr("170.247.170.2")},
	{"c.root-servers.net", netip.MustParseAddr("192.33.4.12")},
	{"d.root-servers.net", netip.MustParseAddr("199.7.91.13")},
	{"e.root-servers.net", netip.MustParseAddr("192.203.230.10")},
	{"f.root-servers.net", netip.MustParseAddr("192.5.5.241")},
	{"g.root-servers.net", netip.MustParseAddr("192.112.36.4")},
	{"h.root-servers.net", netip.MustParseAddr("198.97.190.53")},
	{"i.root-servers.net", netip.MustParseAddr("192.36.148.17")},
	{"j.root-servers.net", netip.MustParseAddr("192.58.128.30")},
	{"k.root-servers.net", netip.MustParseAddr("193.0.14.129")},
	{"l.root-servers.net", netip.MustParseAddr("199.7.83.42")},
	{"m.root-servers.net", netip.MustParseAddr("202.12.27.33")},
}

// Result is what one question of a walk led to.
type Result string

// Results.
const (
	Referral Result = "referral" // "not here: ask these, they hold the zone To"
	Found    Result = "found"    // the records asked for
	Alias    Result = "alias"    // a CNAME: the name continues at To
	NoName   Result = "nxdomain" // the name does not exist
	NoData   Result = "nodata"   // it exists, without records of this type
	Failed   Result = "failed"   // SERVFAIL, REFUSED: see Err
	Silent   Result = "silent"   // no answer in time
	Lame     Result = "lame"     // an answer that leads nowhere
)

// Step is one question of a walk and its answer.
type Step struct {
	Zone    string        `json:"zone"` // whose servers were asked
	Server  string        `json:"server"`
	Addr    netip.Addr    `json:"addr"`
	Name    string        `json:"name"` // what was asked
	Type    uint16        `json:"type"`
	Time    time.Duration `json:"time"`
	Result  Result        `json:"result"`
	To      string        `json:"to,omitempty"`
	Records []Record      `json:"records,omitempty"` // the answer, or the NS records of a referral
	TTL     uint32        `json:"ttl,omitempty"`
	TCP     bool          `json:"tcp,omitempty"`
	AA      bool          `json:"aa,omitempty"`
	RA      bool          `json:"ra,omitempty"`
	// NoGlue says the referral came without its servers' addresses, so
	// they were looked up.
	NoGlue bool   `json:"no_glue,omitempty"`
	Err    string `json:"err,omitempty"`
}

// Walker follows delegations from the root.
type Walker struct {
	Roots []Server
	// Ask sends one question, without asking for recursion.
	Ask func(ctx context.Context, server netip.Addr, name string, typ uint16) (Reply, error)
	// Lookup finds the address of a name server given without one.
	Lookup func(ctx context.Context, name string) ([]netip.Addr, error)
	// Allow says which addresses may be asked. A zone's owner writes its
	// servers' addresses, and could send plumb to one inside your network.
	Allow func(netip.Addr) bool
}

// Limits of a walk: a hostile zone could otherwise lead it on for ever.
const (
	maxSteps   = 24
	maxAliases = 8
	perZone    = 3 // servers tried before giving a zone up
)

// NewWalker is a Walker on the internet.
func NewWalker(lookup func(ctx context.Context, name string) ([]netip.Addr, error)) *Walker {
	return &Walker{
		Roots: Roots,
		Ask: func(ctx context.Context, s netip.Addr, name string, typ uint16) (Reply, error) {
			return Exchange(ctx, netip.AddrPortFrom(s, 53), name, typ, false)
		},
		Lookup: lookup,
		Allow:  Public,
	}
}

// Public reports whether a is an address of the internet, rather than of
// this machine or a private network.
func Public(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsGlobalUnicast() && !a.IsPrivate() && !sharedNAT.Contains(a) && !a.IsLoopback()
}

// sharedNAT is the range of carrier-grade NAT (RFC 6598), also Tailscale's.
var sharedNAT = netip.MustParsePrefix("100.64.0.0/10")

// Walk asks for name's records of type typ, starting at the root, as a
// resolver with an empty cache does. The last step says how it ended.
func (w *Walker) Walk(ctx context.Context, name string, typ uint16) []Step {
	name = canonical(name)
	var steps []Step
	zone, servers := ".", shuffled(w.Roots)
	aliases, noGlue := 0, false
	for len(steps) < maxSteps && ctx.Err() == nil {
		var last Step
		ok := false
		for i, s := range servers {
			if i == perZone || len(steps) >= maxSteps || ctx.Err() != nil {
				break
			}
			var m Reply
			last, m = w.ask(ctx, zone, s, name, typ)
			last.NoGlue = noGlue
			steps = append(steps, last)
			if last.Result == Silent || last.Result == Failed || last.Result == Lame {
				continue // another server may do better
			}
			ok = true
			if last.Result == Referral {
				zone = last.To
				servers, noGlue = w.servers(ctx, m.Message, last.Records)
				if len(servers) == 0 {
					steps[len(steps)-1].Err = "none of these servers has an address that can be asked"
					return steps
				}
			}
			break
		}
		if !ok {
			return steps
		}
		switch last.Result {
		case Found, NoName, NoData:
			return steps
		case Alias:
			if aliases++; aliases > maxAliases {
				steps[len(steps)-1].Err = "too many aliases, one after the other"
				return steps
			}
			name, zone, servers, noGlue = last.To, ".", shuffled(w.Roots), false
		}
	}
	return steps
}

// ask puts the question to one server and says what its answer means.
func (w *Walker) ask(ctx context.Context, zone string, s Server, name string, typ uint16) (Step, Reply) {
	st := Step{Zone: zone, Server: s.Name, Addr: s.Addr, Name: name, Type: typ}
	start := time.Now()
	m, err := w.Ask(ctx, s.Addr, name, typ)
	if err != nil {
		st.Time, st.Err, st.Result = time.Since(start), err.Error(), Failed
		if errors.Is(err, context.DeadlineExceeded) {
			st.Err, st.Result = "no answer", Silent
		}
		return st, m
	}
	st.Time, st.TCP, st.AA, st.RA = m.Time, m.TCP, m.Authoritative, m.RecursionAv
	switch m.Rcode {
	case NoError:
	case NXDomain:
		// With a CNAME, it is where the alias leads that does not exist.
		st.Result, st.Records = NoName, m.Answer
		st.TTL = soaTTL(m.Message)
		return st, m
	default:
		st.Result, st.Err = Failed, RcodeName(m.Rcode)
		return st, m
	}
	end, found := m.Final(name, typ)
	switch {
	case len(found) > 0:
		st.Result, st.Records, st.TTL = Found, m.Answer, found[0].TTL
		return st, m
	case end != name:
		st.Result, st.Records, st.To = Alias, m.Answer, end
		st.TTL = m.Answer[0].TTL
		return st, m
	}
	// A referral names the servers of a zone below this one that holds
	// the name. Anything else in the authority section is not followed.
	for _, r := range m.Authority {
		if r.Type == TypeNS && r.Name != zone && within(r.Name, zone) && within(name, r.Name) {
			if st.To == "" {
				st.To, st.TTL = r.Name, r.TTL
			}
			if r.Name == st.To {
				st.Records = append(st.Records, r)
			}
		}
	}
	switch {
	case st.To != "":
		st.Result = Referral
	case m.Authoritative || slices.ContainsFunc(m.Authority, func(r Record) bool { return r.Type == TypeSOA }):
		st.Result, st.TTL = NoData, soaTTL(m.Message)
	default:
		st.Result, st.Err = Lame, "neither an answer nor other servers to ask"
	}
	return st, m
}

// soaTTL is how long a negative answer may be kept: the SOA record's TTL.
func soaTTL(m *Message) uint32 {
	for _, r := range m.Authority {
		if r.Type == TypeSOA {
			return r.TTL
		}
	}
	return 0
}

// servers are the name servers of a referral with their addresses: those
// that came with it (glue), or else looked up.
func (w *Walker) servers(ctx context.Context, m *Message, ns []Record) (out []Server, noGlue bool) {
	var v6 []Server
	for _, r := range ns {
		for _, a := range m.Additional {
			if (a.Type == TypeA || a.Type == TypeAAAA) && strings.EqualFold(a.Name, r.Value) && w.Allow(a.Addr) {
				if a.Addr.Is4() {
					out = append(out, Server{r.Value, a.Addr})
				} else {
					v6 = append(v6, Server{r.Value, a.Addr})
				}
			}
		}
	}
	if out = append(shuffled(out), v6...); len(out) > 0 { // IPv4 first: it works in more places
		return out, false
	}
	for i, r := range shuffled(ns) {
		if i == perZone || len(out) > 0 {
			break
		}
		addrs, err := w.Lookup(ctx, r.Value)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a = a.Unmap(); w.Allow(a) {
				out = append(out, Server{r.Value, a})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Server) int { return a.Addr.BitLen() - b.Addr.BitLen() })
	return out, true
}

func shuffled[T any](s []T) []T {
	s = slices.Clone(s)
	rand.Shuffle(len(s), func(i, j int) { s[i], s[j] = s[j], s[i] })
	return s
}

// Local reports whether name belongs to a private network or this machine,
// by its form: the root does not know such names, and asking it would only
// leak them (RFC 6761, 6762, 8375).
func Local(name string) bool {
	name = canonical(name)
	if !strings.Contains(name, ".") {
		return true
	}
	for _, z := range []string{"local", "localhost", "internal", "home.arpa", "test", "lan", "home", "corp", "intranet", "onion"} {
		if within(name, z) {
			return true
		}
	}
	return false
}
