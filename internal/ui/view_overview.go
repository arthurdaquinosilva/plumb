package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/charmbracelet/lipgloss"

	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/tuikit/chrome"
	"github.com/arthurdaquinosilva/tuikit/format"
	"github.com/arthurdaquinosilva/tuikit/layout"
	"github.com/arthurdaquinosilva/tuikit/style"
	"github.com/arthurdaquinosilva/tuikit/widget"
)

type phase struct {
	name, about string
	d           time.Duration
	c           lipgloss.Color
}

// ovLayout is where the overview's cards go. Drawing and clicks use the
// same one.
type ovLayout struct {
	w, h  int
	happH int  // What's happening
	grid  bool // a card for each layer, three in a row; or else a list
	cols  []int
	rowH  int // of a row of cards, or of the list
	timeH int // Where the time goes, or in the list layout the chosen layer
}

func (m Model) layout() ovLayout {
	w, h := chrome.BodySize(m.w, m.h)
	l := ovLayout{w: w, h: h}
	lines := len(m.happening(widget.CardInner(w), 99))
	if w < 100 || h < 28 {
		l.rowH = explain.Layers + widget.CardChrome
		l.happH = h - l.rowH - layout.GapY
		if l.happH < widget.CardChrome+1 {
			// Too short for even one line of it: the layers matter more,
			// and their marks still say what is wrong.
			l.happH, l.rowH = 0, h
			return l
		}
		if rest := l.happH - widget.CardChrome - min(lines, 4); rest >= 6+layout.GapY {
			l.timeH = rest - layout.GapY
			l.happH -= rest
		}
		return l
	}
	l.grid = true
	l.cols = layout.Split(w, 1.0/3, 1.0/3, 1.0/3)
	l.happH = widget.CardChrome + min(max(lines, 1), max(2, h/7))
	l.timeH = 5
	if h >= 38 {
		l.timeH = 10
	}
	rest := h - l.happH - l.timeH - 3*layout.GapY
	l.rowH = min(rest/2, 14)
	l.timeH += rest - 2*l.rowH
	return l
}

// layerAt is the layer drawn at a place of the body.
func (m Model) layerAt(x, y int) (explain.Layer, bool) {
	l := m.layout()
	if l.happH > 0 {
		y -= l.happH + layout.GapY
	}
	if !l.grid {
		y -= widget.CardTop
		return explain.Layer(y), y >= 0 && y < explain.Layers
	}
	row := y / (l.rowH + layout.GapY)
	if y < 0 || row > 1 || y%(l.rowH+layout.GapY) == l.rowH {
		return 0, false
	}
	for i, cw := range l.cols {
		if x < cw {
			return explain.Layer(row*3 + i), x >= 0
		}
		x -= cw + layout.GapX
	}
	return 0, false
}

func (m Model) viewOverview(w, h int) string {
	l := m.layout()
	parts := []string{widget.Card("What's happening", style.S.Key.Render("w")+style.S.Muted.Render(" why"), m.happening(widget.CardInner(w), widget.CardBody(l.happH)), w, l.happH, false)}
	if !l.grid {
		parts = append(parts, m.ladder(w, l.rowH))
		if l.timeH > 0 {
			v := m.shown().j.Layers[m.layer]
			var body []string
			for _, s := range format.Wrap(v.Why, widget.CardInner(w)) {
				body = append(body, style.S.Subtle.Render(s))
			}
			body = append(body, "")
			body = append(body, m.facts(m.layer, widget.CardInner(w))...)
			parts = append(parts, widget.Card(m.layer.String(), style.S.Key.Render("enter")+style.S.Muted.Render(" details"), body, w, l.timeH, false))
		}
		return layout.Stack(parts...)
	}
	for row := range 2 {
		var cards []string
		for i, cw := range l.cols {
			cards = append(cards, m.layerCard(explain.Layer(row*3+i), cw, l.rowH))
		}
		parts = append(parts, layout.Row(cards...))
	}
	return layout.Stack(append(parts, m.timeCard(w, l.timeH))...)
}

// happening is the summary and the findings, in at most n lines.
func (m Model) happening(w, n int) []string {
	p := m.shown()
	var out []string
	add := func(st explain.Status, s lipgloss.Style, text string) {
		for i, l := range format.Wrap(text, w-2) {
			lead := mark(st) + " "
			if i > 0 {
				lead = "  "
			}
			out = append(out, lead+s.Render(l))
		}
	}
	first := p.j.Status
	if len(p.j.Findings) == 0 || p.j.Findings[0].Title != p.j.Summary {
		if first == explain.Warn {
			first = explain.Fine // it works; what follows says but
		}
		add(first, style.S.Text, p.j.Summary)
	}
	for _, f := range p.j.Findings {
		if len(out) >= n && n > 0 {
			break
		}
		add(f.Status, style.S.Text, f.Title)
		if n >= 4 && len(p.j.Findings) == 1 || n >= 6 {
			for _, l := range format.Wrap(f.Detail, w-2) {
				out = append(out, "  "+style.S.Muted.Render(l))
			}
		}
	}
	if len(out) < n && p.r.Target.Assume != "" {
		out = append(out, "  "+style.S.Faint.Render(format.Truncate(p.r.Target.Assume, w-2)))
	}
	if len(out) < n && p.r.Target.DroppedLogin {
		out = append(out, "  "+style.S.Faint.Render(format.Truncate("the login in the address was dropped: plumb never sends one", w-2)))
	}
	return out
}

// ladder lists the layers, for terminals too small for a card each.
func (m Model) ladder(w, h int) string {
	p := m.shown()
	inner := widget.CardInner(w)
	var body []string
	for l, v := range p.j.Layers {
		sel := explain.Layer(l) == m.layer
		name := layout.Fit(explain.Layer(l).String(), 7)
		head, note := layout.Fit(v.Headline, 17), v.Note
		if sel {
			glyph := strings.TrimSpace(lipgloss.NewStyle().Render(mark(v.Status)))
			line := glyph + style.Selected().Render(layout.Fit(" "+name+head+" "+note, inner-1))
			body = append(body, line)
			continue
		}
		hs := style.S.Text
		if v.Status < explain.Fine {
			hs = style.S.Faint
		}
		body = append(body, mark(v.Status)+" "+style.S.Muted.Render(name)+hs.Render(head)+" "+style.S.Muted.Render(note))
	}
	return widget.Card("Layers", style.S.Muted.Render(m.checked()), body, w, h, true)
}

// checked says how fresh the measurements are.
func (m Model) checked() string {
	r := m.shown().r
	if r.Check <= 1 {
		return r.Time.Local().Format("15:04:05")
	}
	return fmt.Sprintf("check %d · %s", r.Check, r.Time.Local().Format("15:04:05"))
}

func (m Model) layerCard(l explain.Layer, w, h int) string {
	v := m.shown().j.Layers[l]
	inner := widget.CardInner(w)
	rows := widget.CardBody(h)
	head := style.S.Big
	if v.Status < explain.Fine {
		head = style.S.Faint
	}
	body := []string{layout.Fit(mark(v.Status)+" "+head.Render(v.Headline)+"  "+style.S.Muted.Render(v.Note), inner), ""}
	why := format.Wrap(v.Why, inner)
	if v.Status == explain.Pending {
		why = nil
	}
	facts := m.facts(l, inner)
	room := rows - len(body)
	if room <= 0 {
		why = nil // only the headline fits
	} else if len(why) > room {
		why = why[:room]
		why[room-1] = format.Truncate(why[room-1]+" …", inner)
		if layout.Width(why[room-1]) == inner && !strings.HasSuffix(why[room-1], "…") {
			why[room-1] = format.Truncate(why[room-1], inner-1) + "…"
		}
	}
	for _, s := range why {
		body = append(body, style.S.Muted.Render(s))
	}
	if left := room - len(why) - 1; left > 0 && len(facts) > 0 {
		body = append(body, "")
		body = append(body, facts[:min(left, len(facts))]...)
	}
	return widget.Card(l.String(), "", body, w, h, l == m.layer)
}

// timeCard shows where the time of the first request went.
func (m Model) timeCard(w, h int) string {
	inner, rows := widget.CardInner(w), widget.CardBody(h)
	r := m.shown().r
	title := "Where the time goes"
	if r.HTTP == nil || len(r.HTTP.Hops) == 0 || r.HTTP.Hops[0].Status == 0 {
		s := "nothing was timed: the request was not made"
		if !r.Target.HTTP() && r.TCP != nil && r.TCP.Chosen >= 0 {
			s = fmt.Sprintf("the connection: %s", explain.Ms(r.TCP.Attempts[r.TCP.Chosen].Time))
		} else if !r.Done {
			s = "measuring…"
		}
		return widget.Card(title, "", []string{style.S.Muted.Render(s)}, w, h, false)
	}
	e := r.HTTP.Hops[0]
	info := style.S.Muted.Render(format.Truncate(e.URL, 50))
	if n := len(r.HTTP.Hops); n > 1 {
		info = style.S.Muted.Render(fmt.Sprintf("the first of %d requests", n))
	}
	total := e.Phases.Total()
	if rows < 7 {
		var legend []string
		for _, p := range phases(e.Phases) {
			if p.d > 0 {
				legend = append(legend, style.Dot(p.c)+style.S.Muted.Render(" "+p.name+" ")+style.S.Subtle.Render(explain.Ms(p.d)))
			}
		}
		return widget.Card(title, info, []string{
			phaseBar(e.Phases, inner),
			layout.Fit(style.S.Big.Render(explain.Ms(total))+"   "+strings.Join(legend, "   "), inner),
		}, w, h, false)
	}
	body := append([]string{style.S.Big.Render(explain.Ms(total)) + style.S.Muted.Render("  from the first question to the last byte"), ""}, waterfall(e.Phases, inner)...)
	if left := rows - len(body) - 2; left >= 4 {
		if past := m.totals(); len(past) > 1 {
			vals, peak := widget.Normalize(past, 50)
			body = append(body, "", style.S.Muted.Render(fmt.Sprintf("each check so far, %d of them, at most %s", len(past), explain.Ms(time.Duration(peak*float64(time.Millisecond))))))
			body = append(body, widget.Graph(wide(vals, inner), inner, min(left, 8), widget.Solid(colDelay))...)
		}
	}
	return widget.Card(title, info, body, w, h, false)
}

// wide repeats each value so that a few fill a graph w cells wide.
func wide(v []float64, w int) []float64 {
	n := max(1, min(w/max(len(v), 1), 8))
	out := make([]float64, 0, len(v)*n)
	for _, x := range v {
		for range n {
			out = append(out, x)
		}
	}
	return out
}

// totals are the times of the checks up to the one shown, in milliseconds.
func (m Model) totals() (out []float64) {
	end := len(m.history)
	if m.rewound() {
		end = m.at + 1
	}
	check := 0
	for _, p := range m.history[:end] {
		if h := p.r.HTTP; p.r.Done && p.r.Check != check && h != nil && len(h.Hops) > 0 {
			check = p.r.Check
			out = append(out, float64(h.Hops[0].Phases.Total())/float64(time.Millisecond))
		}
	}
	return out
}

func phaseBar(p report.Phases, w int) string {
	total := p.Total()
	if total <= 0 {
		return ""
	}
	var segs []widget.Segment
	for _, x := range phases(p) {
		segs = append(segs, widget.Segment{Frac: float64(x.d) / float64(total), Color: x.c})
	}
	return widget.StackedBar(segs, w)
}

// waterfall draws each phase where it began and as long as it took.
func waterfall(p report.Phases, w int) []string {
	total := p.Total()
	const label, value = 34, 10
	barW := w - label - value
	if total <= 0 {
		return nil
	}
	var out []string
	var before time.Duration
	for _, x := range phases(p) {
		from := int(float64(before) / float64(total) * float64(barW))
		before += x.d
		n := 0
		if x.d > 0 {
			n = max(1, int(float64(before)/float64(total)*float64(barW))-from)
		}
		from = min(from, barW-n)
		name := style.Dot(x.c) + " " + style.S.Text.Render(layout.Fit(x.name, 9)) + style.S.Muted.Render(x.about)
		bar := strings.Repeat(" ", from) + style.Fill(x.c, n)
		ms := explain.Ms(x.d)
		if x.d == 0 {
			ms = "–"
		}
		out = append(out, layout.Fit(name, label)+layout.Fit(bar, barW)+layout.FitLeft(style.S.Subtle.Render(ms), value))
	}
	return out
}
