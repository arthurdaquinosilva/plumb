// Package explain turns measurements into verdicts and sentences. It
// touches neither the network nor the screen, so every judgement can be
// tested with made-up reports.
//
// It says only what was measured. Silence, a refusal and an error are three
// things; a router that does not answer is not a router that loses packets;
// and "cannot tell" is an answer.
package explain

import (
	"fmt"
	"strings"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/report"
)

// Status is how a layer is doing.
type Status int

// Statuses. The order is that of Worst: what needs attention is higher.
const (
	Pending    Status = iota // not measured yet
	NotAsked                 // the target has no such layer: TCP only, say
	NotReached               // a layer below is broken
	Fine
	Unknown // measured, and it cannot be told
	Warn    // it works, with something worth knowing
	Broken
)

func (s Status) String() string {
	return [...]string{"pending", "not asked", "not reached", "fine", "cannot tell", "attention", "broken"}[s]
}

// Layer is one of the steps to the target, from the bottom up.
type Layer int

// Layers.
const (
	Local Layer = iota
	DNS
	Path
	TCP
	TLS
	HTTP
	Layers int = iota
)

func (l Layer) String() string { return [...]string{"Local", "DNS", "Path", "TCP", "TLS", "HTTP"}[l] }

// Verdict is the judgement on one layer.
type Verdict struct {
	Status   Status
	Headline string // the one measurement that answers its question
	Note     string // what qualifies it: "of 4 addresses"
	Why      string // a sentence or two: what that means
}

// Finding is one thing worth saying about the whole way.
type Finding struct {
	Status Status // Broken, Warn or Unknown
	Layer  Layer
	Title  string // a sentence
	Detail string // why, and what to do about it
	Topic  string // the Learn page about it
}

// Judgement is everything there is to say about a report.
type Judgement struct {
	Status   Status
	Summary  string
	Layers   [Layers]Verdict
	Findings []Finding // the worst first
}

// Titles of Learn pages that findings point to.
const (
	TopicVerdicts = "What the verdicts mean"
	TopicLocal    = "Your side: interface, route and gateway"
	TopicVPN      = "VPNs, proxies and captive portals"
	TopicMTU      = "MTU: how large a packet may be"
	TopicPath     = "The path, and why a silent hop is not a broken one"
	TopicLoss     = "Loss: which hop to believe"
	TopicTCP      = "The TCP handshake: refused, dropped, unreachable"
	TopicFamilies = "IPv4 and IPv6, side by side"
	TopicLoad     = "Delay under load: bufferbloat"
	TopicDNS      = "DNS: who answers for a name"
	TopicNegative = "NXDOMAIN, NODATA and SERVFAIL"
	TopicTTL      = "TTLs, caches and answers that disagree"
	TopicTLS      = "The TLS handshake"
	TopicCerts    = "Certificates, and what goes wrong with them"
	TopicHTTP     = "HTTP: statuses, redirects and who answered"
	TopicTime     = "Where the time goes"
	TopicQUIC     = "HTTP/3 and QUIC"
)

// Thresholds. Below them a number is shown and not remarked on.
const (
	slowLookup    = 500 * time.Millisecond
	slowHandshake = 300 * time.Millisecond // a round trip to the other side of the world
	slowServer    = time.Second            // from the request to the first byte, beyond the round trip
	slowFirstHop  = 30 * time.Millisecond
	minLost       = 2    // probes: one lost is chance
	minLoss       = 0.05 // of the probes
)

// judge gathers a judgement.
type judge struct {
	r   *report.Report
	now time.Time
	out Judgement
}

func (j *judge) say(s Status, l Layer, topic, title, detail string) {
	j.out.Findings = append(j.out.Findings, Finding{s, l, title, detail, topic})
}

// Judge says what r means. r's text should be clean (package clean): the
// sentences quote it.
func Judge(r *report.Report, now time.Time) Judgement {
	if t := r.TCP; t != nil && (t.Chosen < -1 || t.Chosen >= len(t.Attempts)) {
		// A recording may say anything: one that names no attempt used none.
		fixed, tcp := *r, *t
		tcp.Chosen = -1
		fixed.TCP = &tcp
		r = &fixed
	}
	if r.Only != 0 && r.Only != 4 && r.Only != 6 {
		fixed := *r
		fixed.Only = 0
		r = &fixed
	}
	j := &judge{r: r, now: now}
	v := &j.out.Layers
	v[Local] = j.local()
	v[DNS] = j.dns()
	v[TCP] = j.tcp()
	v[Path] = j.path() // TCP first: it decides whether silence matters
	v[TLS] = j.tls()
	v[HTTP] = j.http()
	j.extras()
	j.around()
	j.overall()
	return j.out
}

// broken reports whether a layer below l is, so that l was not reached.
func (j *judge) broken(l Layer) bool {
	for i := Local; i < l; i++ {
		if i != Path && (j.out.Layers[i].Status == Broken || j.out.Layers[i].Status == NotReached) {
			return true
		}
	}
	return false
}

// waiting is the verdict on a layer without a measurement.
func (j *judge) waiting(l Layer) Verdict {
	switch {
	case j.broken(l):
		return Verdict{NotReached, "not reached", "", "A layer below does not work, so there was nothing to try here."}
	case j.r.Done:
		return Verdict{Unknown, "not measured", "", "This was not measured."}
	}
	return Verdict{Pending, "measuring…", "", ""}
}

// overall sums the layers up. The lowest broken layer explains the rest.
func (j *judge) overall() {
	r, o := j.r, &j.out
	// The worst first; among equals the lowest layer, which comes first.
	sorted := make([]Finding, 0, len(o.Findings))
	for _, s := range []Status{Broken, Warn, Unknown} {
		for l := range Layer(Layers) {
			for _, f := range o.Findings {
				if f.Status == s && f.Layer == l {
					sorted = append(sorted, f)
				}
			}
		}
	}
	o.Findings = sorted

	pending := !r.Done && r.Check <= 1
	name := r.Target.Host
	if r.Target.Port != 443 && r.Target.Port != 80 {
		name = r.Target.HostPort()
	}
	top := NotAsked
	for l, v := range o.Layers {
		if Layer(l) == Path && v.Status == Broken && o.Layers[TCP].Status == Fine {
			continue
		}
		if v.Status != NotReached && v.Status != Pending {
			top = max(top, v.Status)
		}
	}
	if len(sorted) > 0 {
		top = max(top, sorted[0].Status)
	}
	switch {
	case top == Broken:
		o.Status = Broken
		o.Summary = name + " cannot be used: something on the way is broken."
		if len(sorted) > 0 {
			o.Summary = sorted[0].Title
		}
	case pending:
		o.Status, o.Summary = Pending, "Measuring the way to "+name+"…"
	case o.Layers[TCP].Status < Fine, o.Layers[TCP].Status == Unknown,
		r.Target.TLS() && r.TLS == nil, r.Target.HTTP() && r.HTTP == nil:
		o.Status, o.Summary = Unknown, "It cannot be told whether "+name+" works: not every layer was measured."
	default:
		o.Status, o.Summary = Fine, name+" works: "+j.works()
		if top == Warn {
			o.Status = Warn
		}
	}
}

// works says what worked, and where the time went.
func (j *judge) works() string {
	r := j.r
	switch {
	case r.HTTP != nil && len(r.HTTP.Hops) > 0:
		p := r.HTTP.Hops[0].Phases
		name, d := Largest(p)
		s := fmt.Sprintf("it answered in %s", Ms(p.Total()))
		if n := len(r.HTTP.Hops); n > 1 {
			var all time.Duration
			for _, h := range r.HTTP.Hops {
				all += h.Phases.Total()
			}
			s = fmt.Sprintf("it answered in %s, over %d requests", Ms(all), n)
			return s + "."
		}
		return s + fmt.Sprintf(", %s of it %s.", Ms(d), name)
	case r.TLS != nil:
		return fmt.Sprintf("an encrypted connection in %s.", Ms(r.TCP.Attempts[r.TCP.Chosen].Time+r.TLS.Time))
	}
	return fmt.Sprintf("it accepts connections, in %s.", Ms(r.TCP.Attempts[r.TCP.Chosen].Time))
}

// Largest is the phase that took longest, and how to say it.
func Largest(p report.Phases) (string, time.Duration) {
	name, d := "looking the name up", p.DNS
	for _, x := range []struct {
		name string
		d    time.Duration
	}{{"opening the connection", p.TCP}, {"agreeing on encryption", p.TLS}, {"waiting for the server", p.Wait}, {"downloading", p.Download}} {
		if x.d > d {
			name, d = x.name, x.d
		}
	}
	return name, d
}

// Ms writes a delay: "0.42 ms", "8.1 ms", "46 ms", "1.23 s".
func Ms(d time.Duration) string {
	ms := float64(d) / float64(time.Millisecond)
	switch {
	case ms < 0.995:
		return fmt.Sprintf("%.2f ms", ms)
	case ms < 9.95:
		return fmt.Sprintf("%.1f ms", ms)
	case ms < 999.5:
		return fmt.Sprintf("%.0f ms", ms)
	case ms < 9995:
		return fmt.Sprintf("%.2f s", ms/1000)
	}
	return fmt.Sprintf("%.0f s", ms/1000)
}

// Days writes a long time roughly: "3 hours", "12 days".
func Days(d time.Duration) string {
	switch h := int(d.Hours()); {
	case h < 1:
		return plural(int(d.Minutes()), "minute")
	case h < 48:
		return plural(h, "hour")
	case h < 24*730:
		return plural(h/24, "day")
	default:
		return plural(h/24/365, "year")
	}
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	if base, ok := strings.CutSuffix(what, "ss"); ok {
		return fmt.Sprintf("%d %ssses", n, base)
	}
	return fmt.Sprintf("%d %ss", n, what)
}

// and joins words: "a, b and c".
func and(s []string) string {
	if len(s) < 2 {
		return strings.Join(s, "")
	}
	return strings.Join(s[:len(s)-1], ", ") + " and " + s[len(s)-1]
}
