package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/tuikit/chrome"
	"github.com/arthurdaquinosilva/tuikit/format"
	"github.com/arthurdaquinosilva/tuikit/layout"
	"github.com/arthurdaquinosilva/tuikit/style"
	"github.com/arthurdaquinosilva/tuikit/widget"
)

// Columns of the path.
const (
	pHop = iota
	pRouter
	pAddr
	pLoss
	pLast
	pAvg
	pBest
	pWorst
	pBar
	pNote
)

// pathLayout is how tall the table is, and the cards under it: the chosen
// hop, and what is known of the whole path. 0 is none.
func (m Model) pathLayout() (tableH, hopH int) {
	_, h := chrome.BodySize(m.w, m.h)
	if h < 22 {
		return h, 0
	}
	hopH = max(9, min(h/3, 14))
	return h - hopH - layout.GapY, hopH
}

func (m Model) pathRows() int {
	h, _ := m.pathLayout()
	return max(1, widget.TableRows(h, 0))
}

func hopTitle(h report.Hop) string {
	if len(h.Addrs) == 0 {
		return "no answer"
	}
	if n := h.Addrs[0].Name; n != "" {
		return n
	}
	return h.Addrs[0].Addr.String()
}

func (m Model) viewPath(w, h int) string {
	p := m.shown().r.Path
	v := m.shown().j.Layers[explain.Path]
	if p == nil || len(p.Hops) == 0 {
		return widget.Card("Path", "", append([]string{mark(v.Status) + " " + style.S.Big.Render(v.Headline), ""}, wrapped(v.Why, widget.CardInner(w))...), w, h, true)
	}
	tableH, hopH := m.pathLayout()
	var far time.Duration // the scale of the bars
	for _, x := range p.Hops {
		far = max(far, x.Avg())
	}
	cur := m.hop
	cur.Pos = min(cur.Pos, len(p.Hops)-1)
	cur.Scroll(len(p.Hops), m.pathRows())
	t := widget.Table{
		Columns: []widget.Column{
			{ID: pHop, Title: "HOP", Width: 3, Right: true},
			{ID: pRouter, Title: "ROUTER", Width: 18, Flex: true},
			{ID: pAddr, Title: "ADDRESS", Width: 26, Prio: 5},
			{ID: pLoss, Title: "LOSS", Width: 5, Right: true},
			{ID: pLast, Title: "LAST", Width: 8, Right: true, Prio: 6},
			{ID: pAvg, Title: "AVG", Width: 8, Right: true},
			{ID: pBest, Title: "BEST", Width: 8, Right: true, Prio: 3},
			{ID: pWorst, Title: "WORST", Width: 8, Right: true, Prio: 4},
			{ID: pBar, Title: "DELAY", Width: 14, Prio: 2},
			{ID: pNote, Title: "WHAT IT MEANS", Width: 39, Prio: 1},
		},
		Rows:   len(p.Hops),
		Cursor: cur,
		Cell:   func(i int, c widget.Column, sel bool) string { return hopCell(p, i, c, sel, far) },
	}
	info := mark(v.Status) + style.S.Muted.Render(" "+v.Headline+", "+v.Note) + sep() + style.S.Muted.Render(fmt.Sprintf("%s, round %d", p.Method, p.Rounds))
	table := t.Render("Path to "+p.Dest.String(), info, w, tableH, true)
	if hopH == 0 {
		return table
	}
	ws := layout.Split(w, 0.5, 0.5)
	return layout.Stack(table, layout.Row(m.hopCard(p, cur.Pos, ws[0], hopH), m.lineCard(ws[1], hopH)))
}

func hopCell(p *report.Path, i int, c widget.Column, sel bool, far time.Duration) string {
	h := p.Hops[i]
	ms := func(d time.Duration) string {
		if h.Got == 0 {
			return "–"
		}
		return explain.Ms(d)
	}
	s, st := "", style.S.Subtle
	switch c.ID {
	case pHop:
		s, st = fmt.Sprint(i+1), style.S.Muted
	case pRouter:
		s, st = hopTitle(h), style.S.Text
		if h.Got == 0 {
			st = style.S.Faint
		}
	case pAddr:
		if len(h.Addrs) > 0 {
			s = h.Addrs[0].Addr.String()
			if n := len(h.Addrs) - 1; n > 0 {
				s = format.Truncate(s, c.Width-3) + fmt.Sprintf(" +%d", n)
			}
		}
		st = style.S.Muted
	case pLoss:
		s = fmt.Sprintf("%.0f%%", h.Loss()*100)
		// Only loss that reaches the target is coloured.
		if from, _ := explain.Loss(p); from > 0 && i+1 >= from && h.Got > 0 && h.Got < h.Sent {
			st = style.FG(style.C.Yellow)
		} else {
			st = style.S.Muted
		}
	case pLast:
		s = ms(h.Last)
	case pAvg:
		s, st = ms(h.Avg()), style.S.Text
	case pBest:
		s = ms(h.Best)
	case pWorst:
		s = ms(h.Worst)
	case pBar:
		if h.Got == 0 || far == 0 {
			return strings.Repeat(" ", c.Width)
		}
		frac := float64(h.Avg()) / float64(far)
		if sel {
			return widget.PlainBar(frac, c.Width)
		}
		return widget.Bar(frac, c.Width, colDelay)
	case pNote:
		var status explain.Status
		if s, status = explain.HopNote(p, i); status > explain.Fine {
			st = style.FG(statusColor(status))
		} else {
			st = style.S.Muted
		}
	}
	if sel {
		return s
	}
	return st.Render(s)
}

// hopCard shows one hop over time.
func (m Model) hopCard(p *report.Path, i, w, h int) string {
	inner, rows := widget.CardInner(w), widget.CardBody(h)
	x := p.Hops[i]
	info := style.S.Muted.Render(fmt.Sprintf("%d of %d answered", x.Got, x.Sent))
	if x.Got == 0 {
		return widget.Card(fmt.Sprintf("Hop %d", i+1), info, wrapped("This router forwards packets and does not say so: it sends no answer when one runs out of hops at it. Many are set up like this. The hops after it answer, so nothing is lost here.", inner), w, h, false)
	}
	body := []string{layout.Fit(style.S.Big.Render(explain.Ms(x.Avg()))+"  "+style.S.Muted.Render(fmt.Sprintf("%s to %s", explain.Ms(x.Best), explain.Ms(x.Worst))), inner)}
	for j, a := range x.Addrs {
		if j > 1 && j < len(x.Addrs)-1 {
			body = append(body, style.S.Muted.Render(fmt.Sprintf("and %d more routers at this distance", len(x.Addrs)-2)))
			break
		}
		body = append(body, layout.Fit(style.S.Subtle.Render(a.Addr.String())+"  "+style.S.Muted.Render(a.Name), inner))
	}
	if left := rows - len(body) - 1; left >= 2 {
		vals := make([]float64, len(x.Past))
		for j, d := range x.Past {
			if d > 0 { // a lost probe leaves a gap
				vals[j] = float64(d) / float64(time.Millisecond)
			}
		}
		norm, _ := widget.Normalize(vals, 1)
		body = append(body, "")
		body = append(body, widget.Graph(wide(norm, inner), inner, left, widget.Solid(colDelay))...)
	}
	return widget.Card(fmt.Sprintf("Hop %d", i+1), info, body, w, h, false)
}

// lineCard says what is known of the path as a whole: its MTU, and how it
// behaves when busy.
func (m Model) lineCard(w, h int) string {
	inner, rows := widget.CardInner(w), widget.CardBody(h)
	r := &m.shown().r
	s := &sheet{w: inner}
	if t := mtuText(r.MTU); t != "" {
		s.add("largest", t)
	} else {
		s.add("largest", "measuring…")
	}
	l := m.load
	if m.rewound() || m.opts.Replay != nil {
		l = r.Load
	}
	switch {
	case l == nil:
		s.raw("")
		s.raw(wrapped("b downloads from the target for a few seconds, to see how much a busy line delays everything else (bufferbloat).", inner)...)
	case l.Err != "":
		s.long("when busy", "not measured: "+l.Err)
	default:
		s.add("quiet line", explain.Ms(l.Idle))
		busy := explain.Ms(l.Loaded)
		if l.Loaded == 0 {
			busy = "…"
		}
		s.add("busy line", fmt.Sprintf("%s, at %.1f Mbit/s", busy, l.Rate()*8/1e6))
		if !l.Running {
			st, title, _ := explain.JudgeLoad(l)
			for i, t := range format.Wrap(title, inner-2) {
				lead := mark(st) + " "
				if i > 0 {
					lead = "  "
				}
				s.raw(lead + style.S.Text.Render(t))
			}
		}
		if left := rows - len(s.lines) - 1; left >= 2 && len(l.Samples) > 0 {
			vals := make([]float64, len(l.Samples))
			for i, d := range l.Samples {
				vals[i] = max(0, float64(d)/float64(time.Millisecond))
			}
			norm, _ := widget.Normalize(vals, 50)
			s.raw("")
			s.raw(widget.Graph(wide(norm, inner), inner, left, widget.Solid(colDelay))...)
		}
	}
	return widget.Card("The line", "", s.lines, w, h, false)
}
