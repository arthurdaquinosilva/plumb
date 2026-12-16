package ui

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/dns"
	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/tuikit/chrome"
	"github.com/arthurdaquinosilva/tuikit/format"
	"github.com/arthurdaquinosilva/tuikit/layout"
	"github.com/arthurdaquinosilva/tuikit/style"
	"github.com/arthurdaquinosilva/tuikit/widget"
)

// twoCards reports whether the details have room for the explanation and
// the measurements side by side.
func twoCards(w int) bool { return w >= 110 }

func (m Model) detailWidth() int {
	w, _ := chrome.BodySize(m.w, m.h)
	if twoCards(w) {
		w = layout.Split(w, 0.42, 0.58)[1]
	}
	return widget.CardInner(w)
}

func (m Model) detailRows() int {
	_, h := chrome.BodySize(m.w, m.h)
	return widget.CardBody(h)
}

// detailLines is what scrolls.
func (m Model) detailLines(inner int) []string {
	w, _ := chrome.BodySize(m.w, m.h)
	facts := m.facts(m.layer, inner)
	if len(facts) == 0 {
		facts = []string{style.S.Muted.Render("nothing was measured here")}
	}
	if twoCards(w) {
		return facts
	}
	return append(append(m.meaning(inner), ""), facts...)
}

func (m Model) viewDetail(w, h int) string {
	inner := m.detailWidth()
	lines := m.detailLines(inner)
	rows := m.detailRows()
	off := min(m.off, max(0, len(lines)-rows))
	info := style.S.Muted.Render(m.checked())
	if len(lines) > rows {
		info = style.S.Muted.Render(fmt.Sprintf("%d–%d of %d", off+1, min(off+rows, len(lines)), len(lines)))
	}
	shown := lines[off:min(len(lines), off+rows)]
	if !twoCards(w) {
		return widget.Card(m.layer.String(), info, shown, w, h, true)
	}
	ws := layout.Split(w, 0.42, 0.58)
	return layout.Row(widget.Card(m.layer.String(), "", m.meaning(widget.CardInner(ws[0])), ws[0], h, false),
		widget.Card("Measured", info, shown, ws[1], h, true))
}

// meaning is the verdict on the focused layer and what was found there.
func (m Model) meaning(w int) []string {
	p := m.shown()
	v := p.j.Layers[m.layer]
	out := []string{layout.Fit(mark(v.Status)+" "+style.S.Big.Render(v.Headline)+"  "+style.S.Muted.Render(v.Note), w), ""}
	for _, l := range format.Wrap(v.Why, w) {
		out = append(out, style.S.Subtle.Render(l))
	}
	for _, f := range p.j.Findings {
		if f.Layer != m.layer {
			continue
		}
		out = append(out, "")
		for i, l := range format.Wrap(f.Title, w-2) {
			lead := mark(f.Status) + " "
			if i > 0 {
				lead = "  "
			}
			out = append(out, lead+style.S.Text.Render(l))
		}
		for _, l := range format.Wrap(f.Detail, w-2) {
			out = append(out, "  "+style.S.Muted.Render(l))
		}
	}
	return out
}

// sheet gathers lines of a label and a value.
type sheet struct {
	w     int
	lines []string
}

const labelW = 12

func (s *sheet) add(label, value string) {
	if value != "" {
		s.lines = append(s.lines, layout.Fit(style.S.Muted.Render(layout.Fit(label, labelW))+style.S.Text.Render(value), s.w))
	}
}

// long adds a value over as many lines as it needs.
func (s *sheet) long(label, value string) {
	for i, l := range format.Wrap(value, max(s.w-labelW, 10)) {
		if i > 0 {
			label = ""
		}
		s.add(label, l)
	}
}

func (s *sheet) head(title string) {
	if len(s.lines) > 0 {
		s.lines = append(s.lines, "")
	}
	s.lines = append(s.lines, layout.Fit(style.S.Title.Render(title), s.w))
}

func (s *sheet) raw(lines ...string) { s.lines = append(s.lines, lines...) }

// facts are a layer's measurements, the most telling first: the cards of
// the overview show as many as fit, the details all.
func (m Model) facts(l explain.Layer, w int) []string {
	p := m.shown()
	s := &sheet{w: w}
	switch r := &p.r; l {
	case explain.Local:
		localFacts(s, r)
	case explain.DNS:
		dnsFacts(s, r)
	case explain.Path:
		pathFacts(s, r)
	case explain.TCP:
		tcpFacts(s, r)
	case explain.TLS:
		tlsFacts(s, r)
	case explain.HTTP:
		httpFacts(s, r)
	}
	return s.lines
}

func localFacts(s *sheet, r *report.Report) {
	l := r.Local
	if l == nil {
		return
	}
	for _, x := range l.Routes {
		fam := "IPv4"
		if x.Dest.Is6() {
			fam = "IPv6"
		}
		s.head(fam)
		if x.Err != "" {
			s.add("route", "none: "+x.Err)
			continue
		}
		s.add("from", x.Source.String())
		gw := x.Gateway
		if gw == "" {
			gw = "none: on the same link"
		}
		s.add("gateway", gw)
		route := x.Prefix
		if route == "default" {
			route += ", as nothing closer matches"
		}
		s.add("route", route)
		kind := x.Iface
		if x.Tunnel {
			kind += ", a VPN's"
		}
		s.add("interface", kind)
		s.add("MTU", fmt.Sprintf("%d bytes", x.MTU))
	}
	s.head("This machine")
	s.add("resolvers", strings.Join(l.Resolvers, ", "))
	if len(l.Hosts) > 0 {
		var a []string
		for _, h := range l.Hosts {
			a = append(a, h.String())
		}
		s.add("/etc/hosts", strings.Join(a, ", "))
	}
	s.add("VPNs up", strings.Join(l.Tunnels, ", "))
	for _, x := range l.Proxies {
		s.add("proxy", x)
	}
}

func dnsFacts(s *sheet, r *report.Report) {
	d := r.DNS
	if d == nil || d.Literal {
		return
	}
	for i, a := range d.Addrs {
		label := ""
		if i == 0 {
			label = "addresses"
		}
		s.add(label, a.String())
	}
	for _, a := range d.Answers {
		for _, x := range a.Records {
			if x.Type == dns.TypeCNAME && a.Type == dns.TypeA {
				s.add("alias", x.Name+" → "+x.Value)
			}
		}
	}
	if n := len(d.Walk); n > 0 {
		last := d.Walk[n-1]
		s.add("held by", last.Zone+" ("+last.Server+")")
		var all time.Duration
		for _, x := range d.Walk {
			all += x.Time
		}
		s.add("from root", fmt.Sprintf("%d questions, %s", n, explain.Ms(all)))
	}
	if d.WalkSkipped != "" {
		s.long("from root", "not asked: "+d.WalkSkipped)
	}
	for _, a := range d.Answers {
		if a.Type == dns.TypeHTTPS && len(a.Records) > 0 {
			s.add("HTTPS", a.Records[len(a.Records)-1].Value)
		}
	}
	for _, a := range d.Answers {
		s.add(dns.TypeName(a.Type), answerText(a)+", "+a.Server)
	}
}

// answerText sums up what a resolver said to one question.
func answerText(a report.Answer) string {
	switch {
	case a.Err != "":
		return a.Err
	case a.Rcode != dns.NoError:
		return dns.RcodeName(a.Rcode)
	}
	var v []string
	for _, x := range a.Records {
		if x.Type == a.Type {
			v = append(v, x.Value)
		}
	}
	if len(v) == 0 {
		return "no such record"
	}
	return strings.Join(v, ", ")
}

func pathFacts(s *sheet, r *report.Report) {
	p := r.Path
	if p != nil && len(p.Hops) > 0 {
		s.add("first", hopTitle(p.Hops[0])+"  "+explain.Ms(p.Hops[0].Avg()))
		if a, b, d := explain.Jump(p); d > 0 && a > 0 {
			s.add("longest leg", fmt.Sprintf("%s, hop %d to %d", explain.Ms(d), a, b))
		}
		if from, loss := explain.Loss(p); from > 0 {
			s.add("loss", fmt.Sprintf("%.0f%%, from hop %d on", loss*100, from))
		} else if p.Reached {
			s.add("loss", "none that matters")
		}
		var quiet []string
		for i, h := range p.Hops {
			if h.Got == 0 {
				quiet = append(quiet, fmt.Sprint(i+1))
			}
		}
		if len(quiet) > 0 {
			s.add("silent hops", strings.Join(quiet, ", "))
		}
		s.add("probes", fmt.Sprintf("%s, %d rounds", p.Method, p.Rounds))
	}
	s.add("path MTU", mtuText(r.MTU))
	if l := r.Load; l != nil && l.Err == "" && !l.Running {
		_, title, _ := explain.JudgeLoad(l)
		s.long("when busy", title)
	}
	if p != nil && len(p.Hops) > 0 {
		s.raw("", style.S.Muted.Render("every hop is in the Path view (2)"))
	}
}

func mtuText(u *report.MTU) string {
	switch {
	case u == nil:
		return ""
	case u.Limit > 0 && u.By != "":
		return fmt.Sprintf("%d bytes, says %s", u.Limit, u.By)
	case u.Path > 0 && u.TooBig > 0:
		return fmt.Sprintf("about %d bytes: larger probes vanish", u.Path)
	case u.Path > 0:
		return fmt.Sprintf("%d bytes get through whole", u.Path)
	case u.Unknown != "":
		return "not known: " + u.Unknown
	}
	return ""
}

func tcpFacts(s *sheet, r *report.Report) {
	t := r.TCP
	if t == nil {
		return
	}
	for i, a := range t.Attempts {
		st := explain.Fine
		what := explain.Ms(a.Time)
		if a.Outcome != report.Connected {
			st, what = explain.Broken, map[string]string{report.Refused: "refused", report.TimedOut: "no answer", report.Unreachable: "unreachable",
				report.NoRoute: "no route here", report.Reset: "closed at once"}[a.Outcome]
			if a.Outcome == report.NoRoute {
				st = explain.NotAsked
			}
			if what == "" {
				what = a.Err
			}
		}
		used := ""
		if i == t.Chosen {
			used = " · used"
		}
		s.raw(layout.Spread(mark(st)+" "+style.S.Text.Render(a.Addr.Addr().String()), style.S.Muted.Render(what+used), s.w))
	}
	if t.More > 0 {
		s.raw(style.S.Muted.Render(fmt.Sprintf("  and %d more, not tried", t.More)))
	}
	if t.Chosen >= 0 && t.Chosen < len(t.Attempts) {
		if i := t.Attempts[t.Chosen].Info; i != nil {
			s.head("What the kernel knows of it")
			s.add("round trip", fmt.Sprintf("%s ± %s", explain.Ms(i.RTT), explain.Ms(i.RTTVar)))
			s.add("MSS", fmt.Sprintf("%d bytes of data in a packet", i.MSS))
			s.add("window", fmt.Sprintf("%s before the first pause", format.Bytes(uint64(max(i.Cwnd, 0)))))
			s.add("sent again", fmt.Sprintf("%d packets", i.Retrans))
		}
	}
}

func tlsFacts(s *sheet, r *report.Report) {
	t := r.TLS
	if t == nil {
		return
	}
	now := r.Time
	if len(t.Chain) > 0 {
		c := t.Chain[0]
		life, left := c.NotAfter.Sub(c.NotBefore), c.NotAfter.Sub(now)
		text := explain.Days(left) + " left"
		col := style.C.Green
		if left < 0 {
			text, col = explain.Days(-left)+" ago", style.C.Red
		} else if t.Problem != "" {
			col = style.C.Yellow
		}
		if life > 0 && s.w > 40 {
			s.add("valid", widget.Bar(widget.Clamp(float64(left)/float64(life), 0, 1), s.w-labelW-18, col)+"  "+text)
		} else {
			s.add("expires", text)
		}
	}
	s.add("cipher", t.Cipher)
	s.add("key from", t.Curve)
	s.add("ALPN", t.ALPN)
	s.add("asked for", t.ServerName)
	if t.Err != "" {
		s.long("answer", t.Err)
	}
	s.add("only speaks", t.OnlyOld)
	for i, c := range t.Chain {
		title := "Certificate"
		if i > 0 {
			title = fmt.Sprintf("Signed by: certificate %d", i+1)
		}
		s.head(title)
		s.add("for", c.Subject)
		if len(c.Names) > 0 {
			names := strings.Join(c.Names, ", ")
			if c.MoreNames > 0 {
				names += fmt.Sprintf(" and %d more", c.MoreNames)
			}
			s.long("names", names)
		}
		s.add("issued by", c.Issuer)
		s.add("from", c.NotBefore.Local().Format("2006-01-02 15:04"))
		s.add("until", c.NotAfter.Local().Format("2006-01-02 15:04"))
		s.add("key", c.Key+", signed with "+c.Signature)
	}
	if t.Trusted != "" {
		s.head("Vouched for by")
		s.add("root", t.Trusted)
	}
	if t.Detail != "" {
		s.head("The verifier's words")
		s.raw(wrapped(t.Detail, s.w)...)
	}
}

func wrapped(t string, w int) (out []string) {
	for _, l := range format.Wrap(t, w) {
		out = append(out, style.S.Subtle.Render(l))
	}
	return out
}

func httpFacts(s *sheet, r *report.Report) {
	h := r.HTTP
	if h == nil || len(h.Hops) == 0 {
		return
	}
	last := h.Hops[len(h.Hops)-1]
	s.add("through", explain.CDN(last))
	size := format.Bytes(uint64(max(last.Bytes, 0)))
	if last.Cut {
		size = "more than " + size + ", the rest not read"
	}
	s.add("size", size)
	s.add("type", last.Get("Content-Type"))
	s.add("server", last.Get("Server"))
	if q := r.QUIC; q != nil {
		t := "offered, and QUIC does not get through"
		if q.Answered {
			t = fmt.Sprintf("offered, QUIC answers in %s (%s)", explain.Ms(q.Time), strings.Join(q.Versions, ", "))
		}
		s.add("HTTP/3", t)
	} else if r.Target.Scheme == "https" && r.Done {
		s.add("HTTP/3", "not offered")
	}
	for i, e := range h.Hops {
		s.head(fmt.Sprintf("Request %d", i+1))
		s.long("GET", e.URL)
		s.add("at", e.Addr)
		if e.Status > 0 {
			s.add("answer", fmt.Sprintf("%d, %s", e.Status, e.Proto))
		}
		s.long("failed", e.Err)
		if s.w >= 70 {
			s.raw("")
			s.raw(waterfall(e.Phases, s.w)...)
		} else {
			s.raw(phaseBar(e.Phases, s.w))
		}
		shown := slices.DeleteFunc(slices.Clone(e.Headers), func(x report.Header) bool { return x.Value == "" })
		if len(shown) > 0 {
			s.raw("")
		}
		for _, x := range shown {
			s.lines = append(s.lines, layout.Fit(style.S.Muted.Render(strings.ToLower(x.Name)+": ")+style.S.Subtle.Render(x.Value), s.w))
		}
	}
	if h.Stopped != "" {
		s.head("Stopped")
		s.raw(wrapped(h.Stopped, s.w)...)
	}
}
