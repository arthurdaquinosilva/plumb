package ui

import (
	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/tuikit/chrome"
)

// step moves through the past by d reports; past the newest is the present.
func (m *Model) rewind(d int) {
	if len(m.history) < 2 {
		m.say("nothing to rewind to yet", false)
		if m.opts.Rewind <= 0 {
			m.say("rewind is off (--rewind 0)", true)
		}
		return
	}
	at := m.at
	if !m.rewound() {
		at = len(m.history) - 1
	}
	m.goTo(at + d)
}

func (m *Model) goTo(i int) {
	if m.at = max(0, i); m.at >= len(m.history)-1 {
		m.at = -1
	}
	m.off = 0
}

// changes are the reports where the verdict became another.
func (m Model) changes() (out []int) {
	was := explain.Pending
	for i, p := range m.history {
		if s := p.j.Status; s != explain.Pending && s != was {
			if was != explain.Pending || s > explain.Fine {
				out = append(out, i)
			}
			was = s
		}
	}
	return out
}

// jump goes to the change before or after the moment shown.
func (m *Model) jump(d int) {
	at := m.at
	if !m.rewound() {
		at = len(m.history) - 1
	}
	all := m.changes()
	if d < 0 {
		for i := len(all) - 1; i >= 0; i-- {
			if all[i] < at {
				m.goTo(all[i])
				return
			}
		}
		m.say("the verdict did not change before this", false)
		return
	}
	for _, i := range all {
		if i > at {
			m.goTo(i)
			return
		}
	}
	m.at = -1
}

func (m Model) timeline() chrome.Timeline {
	p := m.shown()
	t := chrome.Timeline{Time: p.r.Time.Local(), Ago: m.last.r.Time.Sub(p.r.Time), Pos: m.at, Len: len(m.history),
		Right: chrome.Hint("esc", "live") + "   " + chrome.Hint("[ ]", "step") + "   " + chrome.Hint("{ }", "change")}
	for _, i := range m.changes() {
		s := m.history[i].j.Status
		glyph := map[explain.Status]string{explain.Fine: "●", explain.Warn: "▲", explain.Broken: "◆"}[s]
		if glyph == "" {
			glyph = "?"
		}
		t.Marks = append(t.Marks, chrome.Mark{Pos: i, Glyph: glyph, Color: statusColor(s), Rank: int(s)})
	}
	return t
}

// timelineShown reports whether the footer is the timeline.
func (m Model) timelineShown() bool {
	return m.rewound() && m.question == nil && m.input == nil && m.palette == nil && !m.help && !m.learning && m.tab != tabLearn && m.tab != tabMachine
}
