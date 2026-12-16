package ui

import (
	"fmt"
	"strings"

	"github.com/arthurdaquinosilva/plumb/internal/dns"
	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/tuikit/chrome"
	"github.com/arthurdaquinosilva/tuikit/format"
	"github.com/arthurdaquinosilva/tuikit/layout"
	"github.com/arthurdaquinosilva/tuikit/style"
	"github.com/arthurdaquinosilva/tuikit/widget"
)

// answersHeight is how tall the card of the resolver's answers is.
func (m Model) answersHeight() int {
	_, h := chrome.BodySize(m.w, m.h)
	d := m.shown().r.DNS
	if d == nil {
		return h
	}
	n := 1 + len(d.Answers)
	if h >= 24 {
		n++ // a blank line under the headline
	}
	return min(widget.CardChrome+n, h/2)
}

// walkHeights are those of the walk's table and of the card under it.
func (m Model) walkHeights() (table, step int) {
	_, h := chrome.BodySize(m.w, m.h)
	h -= m.answersHeight() + layout.GapY
	if h < 17 {
		return h, 0
	}
	step = min(h/2, 11)
	return h - step - layout.GapY, step
}

func (m Model) walkRows() int {
	h, _ := m.walkHeights()
	return max(1, widget.TableRows(h, 0))
}

func (m Model) viewNames(w, h int) string {
	p := m.shown()
	d, v := p.r.DNS, p.j.Layers[explain.DNS]
	inner := widget.CardInner(w)
	head := layout.Fit(mark(v.Status)+" "+style.S.Big.Render(v.Headline)+"  "+style.S.Muted.Render(v.Note), inner)
	if d == nil || d.Literal {
		return widget.Card("Names", "", append([]string{head, ""}, wrapped(v.Why, inner)...), w, h, true)
	}
	// What the resolver says.
	ah := m.answersHeight()
	body := []string{head}
	if ah >= widget.CardChrome+2+len(d.Answers) {
		body = append(body, "")
	}
	for _, a := range d.Answers {
		st := explain.Fine
		if a.Err != "" || a.Rcode != dns.NoError {
			st = explain.Warn
		}
		ttl := ""
		if len(a.Records) > 0 {
			ttl = fmt.Sprintf("TTL %ds", a.Records[0].TTL)
		}
		right := style.S.Muted.Render(strings.Join(nonEmpty(ttl, explain.Ms(a.Time), format.Truncate(a.Server, 34)), " · "))
		body = append(body, layout.Spread(mark(st)+" "+style.S.Muted.Render(layout.Fit(dns.TypeName(a.Type), 7))+style.S.Text.Render(answerText(a)), right, inner))
	}
	answers := widget.Card("What your resolver says of "+p.r.Target.Host, style.S.Muted.Render(m.checked()), body, w, ah, false)

	th, sh := m.walkHeights()
	if d.WalkSkipped != "" || len(d.Walk) == 0 {
		text := d.WalkSkipped
		if text == "" {
			text = "asking the root servers, and then each server they lead to…"
		}
		return layout.Stack(answers, widget.Card("From the root", "", wrapped(text, inner), w, h-ah-layout.GapY, true))
	}
	cur := m.step
	cur.Pos = min(cur.Pos, len(d.Walk)-1)
	cur.Scroll(len(d.Walk), m.walkRows())
	t := widget.Table{
		Columns: []widget.Column{
			{ID: 0, Title: "WHO HOLDS", Width: 16},
			{ID: 1, Title: "SERVER ASKED", Width: 24, Prio: 2},
			{ID: 2, Title: "ADDRESS", Width: 24, Prio: 3},
			{ID: 3, Title: "TIME", Width: 8, Right: true},
			{ID: 4, Title: "ANSWER", Width: 24, Flex: true},
		},
		Rows: len(d.Walk), Cursor: cur,
		Cell: func(i int, c widget.Column, sel bool) string {
			x := d.Walk[i]
			s, st := "", style.S.Subtle
			switch c.ID {
			case 0:
				s, st = zoneTitle(x.Zone), style.S.Text
			case 1:
				s = x.Server
			case 2:
				s, st = x.Addr.String(), style.S.Muted
			case 3:
				s = explain.Ms(x.Time)
			case 4:
				var status explain.Status
				if s, status = stepText(x); status > explain.Fine {
					st = style.FG(statusColor(status))
				} else {
					st = style.S.Text
				}
			}
			if sel {
				return s
			}
			return st.Render(s)
		},
	}
	parts := []string{answers, t.Render("From the root", style.S.Muted.Render("as a resolver with an empty cache asks"), w, th, true)}
	if sh > 0 {
		parts = append(parts, stepCard(d.Walk[cur.Pos], w, sh))
	}
	return layout.Stack(parts...)
}

func nonEmpty(s ...string) (out []string) {
	for _, x := range s {
		if x != "" {
			out = append(out, x)
		}
	}
	return out
}

func zoneTitle(z string) string {
	if z == "." {
		return ". (the root)"
	}
	return z
}

// stepText says in a few words what a server answered.
func stepText(x dns.Step) (string, explain.Status) {
	switch x.Result {
	case dns.Referral:
		if x.Err != "" {
			return x.Err, explain.Warn
		}
		return fmt.Sprintf("ask %s's servers", x.To), explain.Fine
	case dns.Found:
		var v []string
		for _, r := range x.Records {
			if r.Type == x.Type {
				v = append(v, r.Value)
			}
		}
		return strings.Join(v, ", "), explain.Fine
	case dns.Alias:
		return "an alias of " + x.To, explain.Fine
	case dns.NoName:
		return "no such name (NXDOMAIN)", explain.Warn
	case dns.NoData:
		return "no such record (NODATA)", explain.Warn
	case dns.Silent:
		return "no answer", explain.Warn
	}
	return x.Err, explain.Warn
}

func stepCard(x dns.Step, w, h int) string {
	s := &sheet{w: widget.CardInner(w)}
	s.add("asked", x.Name+" "+dns.TypeName(x.Type)+"?")
	said, _ := stepText(x)
	s.add("answered", said)
	var flags []string
	if x.AA {
		flags = append(flags, "authoritative: this server holds the zone")
	}
	if x.RA {
		flags = append(flags, "offers to ask around, as resolvers do")
	}
	if x.TCP {
		flags = append(flags, "over TCP: too long for UDP")
	}
	if x.NoGlue {
		flags = append(flags, "its address had to be looked up")
	}
	s.add("flags", strings.Join(flags, ", "))
	if x.TTL > 0 {
		s.add("keep for", explain.Days(ttlTime(x.TTL))+fmt.Sprintf(" (TTL %d)", x.TTL))
	}
	for i, r := range x.Records {
		label := ""
		if i == 0 {
			label = "records"
		}
		s.add(label, fmt.Sprintf("%s  %s  %s", r.Name, dns.TypeName(r.Type), r.Value))
	}
	return widget.Card("The servers of "+zoneTitle(x.Zone), style.S.Muted.Render(x.Server), s.lines, w, h, false)
}
