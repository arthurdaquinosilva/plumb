package ui

import (
	"fmt"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/tuikit/chrome"
	"github.com/arthurdaquinosilva/tuikit/format"
	"github.com/arthurdaquinosilva/tuikit/layout"
	"github.com/arthurdaquinosilva/tuikit/style"
	"github.com/arthurdaquinosilva/tuikit/widget"
)

// View implements tea.Model.
func (m Model) View() string {
	w, h := chrome.BodySize(m.w, m.h)
	var body string
	switch {
	case m.w < chrome.MinWidth || m.h < chrome.MinHeight:
		// chrome.Screen asks for a bigger terminal.
	case m.palette != nil:
		body = m.viewPalette(w, h)
	case m.help:
		body = chrome.HelpScrolled(style.S.Muted.Render("plumb "+m.opts.Version), helpGroups, helpNote(), w, h, m.helpOff)
	case m.tab == tabLearn || m.learning:
		body = widget.Card("Learn", style.S.Muted.Render(format.Percent(m.learn.ScrollPercent()*100)), strings.Split(m.learn.View(), "\n"), w, h, true)
	case m.tab == tabMachine:
		body = m.viewMachine(w, h)
	case m.target.Host == "":
		body = m.viewWelcome(w, h)
	case !m.measured():
		body = chrome.Loading(logo, "measuring the way to "+m.target.Host+"…", w, h)
	case m.tab == tabPath:
		body = m.viewPath(w, h)
	case m.tab == tabNames:
		body = m.viewNames(w, h)
	case m.detail:
		body = m.viewDetail(w, h)
	default:
		body = m.viewOverview(w, h)
	}
	return chrome.Screen{Header: m.header(), Body: body, Footer: m.footer()}.Render(m.w, m.h)
}

func (m Model) viewWelcome(w, h int) string {
	body := []string{style.S.Big.Render("Which address?"), ""}
	for _, l := range format.Wrap("Type a name, an IP, host:port or a URL, and press enter. plumb follows a connection to it through every layer (your network, DNS, the path, TCP, TLS, HTTP) and says what it finds.", widget.CardInner(w)) {
		body = append(body, style.S.Subtle.Render(l))
	}
	body = append(body, "")
	for _, e := range [][2]string{{"example.com", "https, port 443"}, {"http://example.com/page", "a page, in clear text"}, {"db.example.com:5432", "any TCP port"}, {"tls://mail.example.com:993", "TLS, without HTTP"}, {"1.1.1.1", "an address: no DNS"}} {
		body = append(body, "  "+style.S.Text.Render(layout.Fit(e[0], 30))+style.S.Muted.Render(e[1]))
	}
	body = append(body, "", style.S.Muted.Render("esc puts the question away: then 4 shows this machine's own ports and connections, and t asks again"))
	return widget.Card("plumb", "", body, w, h, true)
}

func (m Model) header() chrome.Header {
	active := int(m.tab)
	switch {
	case m.help, m.palette != nil:
		active = -1
	case m.learning:
		active = int(tabLearn)
	}
	var status []string
	if m.opts.Demo {
		status = append(status, style.S.Muted.Render("demo"))
	}
	dot := func(c lipgloss.Color, glyph, s string) string {
		return style.FG(c).Render(glyph) + style.S.Muted.Render(" "+s)
	}
	if m.measured() {
		if n := m.shown().r.Only; n == 4 || n == 6 {
			status = append(status, style.S.Muted.Render(fmt.Sprintf("IPv%d only", n)))
		}
	}
	if m.target.Host != "" {
		status = append(status, style.S.Subtle.Render(format.Truncate(m.target.String(), 60)))
	}
	p := m.opts.Replay
	switch {
	case m.rewound():
		status = append(status, dot(style.C.Purple, "◀", "rewind  ")+style.S.Subtle.Render(m.shown().r.Time.Local().Format("15:04:05")))
	case p != nil && m.measured():
		at := " · " + m.last.r.Time.Local().Format("15:04:05")
		switch {
		case p.Ended():
			status = append(status, dot(style.C.Purple, "■", "replay ended"+at))
		case p.Paused():
			status = append(status, dot(style.C.Yellow, "‖", "replay paused"+at))
		default:
			status = append(status, dot(style.C.Purple, "▶", fmt.Sprintf("replay ×%g", p.Speed())+at))
		}
	case m.target.Host == "":
		status = append(status, dot(style.C.Yellow, "○", "no address"))
	case m.paused:
		status = append(status, dot(style.C.Yellow, "‖", "paused"))
	case !m.last.r.Done:
		status = append(status, dot(style.C.Yellow, "○", "measuring"))
	default:
		status = append(status, dot(style.C.Green, "●", "live "+m.opts.Interval.String()))
	}
	return chrome.Header{Logo: logo, Tabs: tabs, Active: active, Status: status}
}

func (m Model) footer() string {
	if q := m.question; q != nil {
		return chrome.Question(q.msg, m.w)
	}
	if in := m.input; in != nil {
		text := tail(in.text, m.w-layout.Width(in.label)-44)
		if in.live != nil {
			return layout.Spread("  "+style.S.Key.Render(in.label)+" "+style.S.Text.Render(text)+cursor(), chrome.Hint("enter", "apply")+"    "+chrome.Hint("esc", "clear")+"  ", m.w)
		}
		return chrome.Prompt(in.label, style.S.Text.Render(text)+cursor(), m.w)
	}
	if m.timelineShown() {
		return m.timeline().Render(m.w)
	}
	hint := chrome.Hint
	var hints []string
	end := []string{hint("?", "all keys"), hint("q", "quit")}
	switch {
	case m.palette != nil:
		hints = []string{hint("↑↓", "choose"), hint("enter", "do it"), hint("esc", "close")}
	case m.help:
		hints = []string{hint("↑↓", "scroll"), hint("esc", "close")}
	case m.learning:
		hints = append([]string{hint("esc", "back"), hint("↑↓", "scroll")}, end...)
	case m.tab == tabLearn:
		hints = append([]string{hint("↑↓", "scroll"), hint("tab", "next view")}, end...)
	case m.tab == tabMachine:
		hints = append([]string{hint("↑↓", "select"), hint("/", "filter"), hint("t", "address"), hint("w", "why")}, end...)
	case m.target.Host == "":
		hints = append([]string{hint("t", "address"), hint("tab", "next view")}, end...)
	case m.detail:
		hints = append([]string{hint("←→", "layer"), hint("↑↓", "scroll"), hint("w", "why"), hint("esc", "back")}, end...)
	case m.tab == tabPath:
		hints = append([]string{hint("↑↓", "select"), hint("b", "busy line"), hint("r", "again"), hint("[", "rewind"), hint("w", "why")}, end...)
	case m.tab == tabNames:
		hints = append([]string{hint("↑↓", "select"), hint("r", "again"), hint("[", "rewind"), hint("w", "why")}, end...)
	case m.opts.Demo:
		hints = append([]string{hint("←→↑↓", "select"), hint("enter", "details"), hint("n", "next target"), hint("w", "why")}, end...)
	default:
		hints = append([]string{hint("←→↑↓", "select"), hint("enter", "details"), hint("t", "address"), hint("r", "again"), hint("w", "why")}, end...)
	}
	right := ""
	switch {
	case m.status != "" && m.opts.Now().Before(m.statusEnd):
		c := style.C.Green
		if m.statusErr {
			c = style.C.Red
		}
		right = style.FG(c).Render(m.status)
	case m.load != nil && m.load.Running:
		right = style.FG(style.C.Accent).Render(fmt.Sprintf("downloading: %s in %s", format.Bytes(uint64(max(m.load.Bytes, 0))), explain.Ms(m.load.Took)))
	case m.tab == tabMachine && m.filter != "":
		right = style.S.Muted.Render("filter ") + style.FG(style.C.Yellow).Render(m.filter)
	}
	return chrome.Footer(hints, right, m.w)
}

// tail keeps the end of s, where one types, when it is wider than w.
func tail(s string, w int) string {
	r := []rune(s)
	if layout.Width(s) <= w {
		return s
	}
	for len(r) > 0 && layout.Width(string(r)) >= w {
		r = r[1:]
	}
	return "…" + string(r)
}

// Verdict is the judgement on screen as plain text.
func (m Model) Verdict() string {
	p := m.shown()
	return p.r.Target.String() + " · " + p.r.Time.Local().Format("2006-01-02 15:04:05") + "\n\n" + explain.Text(p.j, 100)
}

// phases are the parts of a request's time, with the colour each has
// everywhere.
func phases(p report.Phases) []phase {
	return []phase{
		{"DNS", "looking the name up", p.DNS, colDNS},
		{"TCP", "opening the connection", p.TCP, colTCP},
		{"TLS", "agreeing on encryption", p.TLS, colTLS},
		{"wait", "until the first byte", p.Wait, colWait},
		{"download", "reading the page", p.Download, colDownload},
	}
}
