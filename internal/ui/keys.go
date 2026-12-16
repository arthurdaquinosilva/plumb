package ui

import (
	"fmt"
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/arthurdaquinosilva/plumb/internal/clean"
	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/plumb/internal/probe"
	"github.com/arthurdaquinosilva/plumb/internal/target"
	"github.com/arthurdaquinosilva/tuikit/chrome"
	"github.com/arthurdaquinosilva/tuikit/style"
	"github.com/arthurdaquinosilva/tuikit/widget"
)

var helpGroups = []chrome.Group{
	{Title: "General", Items: []chrome.Binding{
		{Keys: "1 – 5", Desc: "Overview · Path · Names · Machine · Learn"},
		{Keys: "tab", Desc: "next view"},
		{Keys: "ctrl+p", Desc: "find a command by name"},
		{Keys: "w", Desc: "why: the Learn page about what is on screen"},
		{Keys: "y", Desc: "copy the verdict, as plumb why prints it"},
		{Keys: "?", Desc: "toggle this help"},
		{Keys: "q ctrl+c", Desc: "quit"},
	}},
	{Title: "Measuring", Items: []chrome.Binding{
		{Keys: "t", Desc: "follow another address"},
		{Keys: "n", Desc: "the demo's next target"},
		{Keys: "r", Desc: "check every layer again, now"},
		{Keys: "b", Desc: "busy: the delay while downloading (asks first)"},
		{Keys: "space", Desc: "pause or resume (or a replay)"},
		{Keys: "+ -", Desc: "replay faster · slower"},
	}},
	{Title: "Looking", Items: []chrome.Binding{
		{Keys: "←→↑↓ hjkl", Desc: "choose a layer, a hop, a step"},
		{Keys: "enter", Desc: "its details"},
		{Keys: "esc", Desc: "back"},
		{Keys: "/", Desc: "filter (Machine)"},
		{Keys: "pgup pgdn", Desc: "scroll by a page"},
		{Keys: "home end", Desc: "first · last"},
	}},
	{Title: "The past", Items: []chrome.Binding{
		{Keys: "[ ]", Desc: "rewind: one report back · forward (esc: live)"},
		{Keys: "{ }", Desc: "rewind: where the verdict changed, before · after"},
	}},
}

func helpNote() []string {
	return []string{style.S.Muted.Render("plumb probes only the address you give and what is on the way to it. Learn (5) explains every number.")}
}

func (m *Model) askTarget() {
	m.input = &input{label: "address", done: func(m *Model, s string) tea.Cmd {
		if strings.TrimSpace(s) == "" {
			return nil
		}
		t, err := target.Parse(s)
		if err != nil {
			m.say(clean.Limited(err.Error(), 200), true)
			return nil
		}
		return m.follow(t)
	}}
}

func (m Model) handleKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	k := msg.String()
	if k == "ctrl+c" {
		m.stop()
		return m, tea.Quit
	}
	switch {
	case m.question != nil:
		q := m.question
		m.question = nil
		if k == "y" || k == "enter" {
			return m, q.yes(&m)
		}
		return m, nil
	case m.input != nil:
		return m.inputKey(msg)
	case m.palette != nil:
		return m.paletteKey(msg)
	}
	switch k {
	case "q":
		m.stop()
		return m, tea.Quit
	case "ctrl+p":
		m.palette = &palette{}
		return m, nil
	case "?":
		m.help, m.helpOff = !m.help, 0
		return m, nil
	case "1", "2", "3", "4", "5":
		return m, m.switchTab(tab(k[0] - '1'))
	case "tab":
		return m, m.switchTab((m.tab + 1) % tab(len(tabs)))
	case "shift+tab":
		return m, m.switchTab((m.tab + tab(len(tabs)) - 1) % tab(len(tabs)))
	}
	if m.help {
		switch k {
		case "esc":
			m.help = false
		case "up", "k":
			m.helpOff = max(0, m.helpOff-1)
		case "down", "j":
			bw, bh := chrome.BodySize(m.w, m.h)
			m.helpOff = min(m.helpOff+1, max(0, len(chrome.HelpLines(helpGroups, helpNote(), bw))-widget.CardBody(bh)))
		}
		return m, nil
	}
	if m.learning || m.tab == tabLearn {
		if k == "esc" || k == "w" {
			m.learning = false
			return m, nil
		}
		switch k {
		case "home", "g":
			m.learn.GotoTop()
			return m, nil
		case "end", "G":
			m.learn.GotoBottom()
			return m, nil
		case "up", "down", "k", "j", "pgup", "pgdown":
			var cmd tea.Cmd
			m.learn, cmd = m.learn.Update(msg)
			return m, cmd
		}
	}
	switch k {
	case "w":
		m.openLearn(m.topic())
		return m, nil
	case "t":
		if m.opts.Replay != nil {
			m.say("a recording has one target", true)
			return m, nil
		}
		m.askTarget()
		return m, nil
	case "n":
		if m.opts.Demo {
			return m, m.nextDemo()
		}
	case "r":
		return m, m.again()
	case "b":
		m.askLoad()
		return m, nil
	case "y":
		if m.measured() && m.opts.Copy != nil {
			text, put := m.Verdict(), m.opts.Copy
			m.say("the verdict is on the clipboard, if the terminal allows it", false)
			return m, func() tea.Msg { put(text); return nil }
		}
	case " ":
		return m, m.pause()
	case "[":
		m.rewind(-1)
		return m, nil
	case "]":
		m.rewind(1)
		return m, nil
	case "{":
		m.jump(-1)
		return m, nil
	case "}":
		m.jump(1)
		return m, nil
	case "+", "=", "-":
		if p := m.opts.Replay; p != nil {
			if k == "-" {
				p.SetSpeed(p.Speed() / 2)
			} else {
				p.SetSpeed(p.Speed() * 2)
			}
		}
		return m, nil
	case "esc":
		switch {
		case m.detail:
			m.detail, m.off = false, 0
		case m.rewound():
			m.at = -1
		case m.load != nil && m.load.Running:
			m.endLoad()
			m.load = nil
		case m.tab == tabMachine && m.filter != "":
			m.filter = ""
		}
		return m, nil
	}
	switch m.tab {
	case tabOverview:
		return m.overviewKey(k)
	case tabPath:
		if p := m.shown().r.Path; p != nil {
			listKey(&m.hop, k, len(p.Hops), m.pathRows())
		}
	case tabNames:
		if d := m.shown().r.DNS; d != nil {
			listKey(&m.step, k, len(d.Walk), m.walkRows())
		}
	case tabMachine:
		if k == "/" {
			m.input = &input{label: "/", text: m.filter, live: func(m *Model, s string) { m.filter, m.sock = s, widget.Cursor{} },
				done: func(*Model, string) tea.Cmd { return nil }}
			return m, nil
		}
		listKey(&m.sock, k, len(m.socketRows()), m.machineRows())
	}
	return m, nil
}

// listKey moves the cursor of a list of n rows, of which rows show.
func listKey(c *widget.Cursor, k string, n, rows int) {
	d := 0
	switch k {
	case "up", "k":
		d = -1
	case "down", "j":
		d = 1
	case "pgup":
		d = -rows
	case "pgdown":
		d = rows
	case "home", "g":
		d = -n
	case "end", "G":
		d = n
	default:
		return
	}
	c.Move(d, n, max(rows, 1))
}

func (m Model) overviewKey(k string) (tea.Model, tea.Cmd) {
	if m.detail {
		lines := len(m.detailLines(m.detailWidth()))
		top := max(0, lines-m.detailRows())
		switch k {
		case "up", "k":
			m.off = max(0, m.off-1)
		case "down", "j":
			m.off = min(top, m.off+1)
		case "pgup":
			m.off = max(0, m.off-m.detailRows())
		case "pgdown":
			m.off = min(top, m.off+m.detailRows())
		case "home", "g":
			m.off = 0
		case "end", "G":
			m.off = top
		case "left", "h":
			m.layer, m.off = explain.Layer((int(m.layer)+explain.Layers-1)%explain.Layers), 0
		case "right", "l":
			m.layer, m.off = explain.Layer((int(m.layer)+1)%explain.Layers), 0
		}
		return m, nil
	}
	cols := 1
	if m.layout().grid {
		cols = 3
	}
	l := int(m.layer)
	switch k {
	case "left", "h":
		l--
	case "right", "l":
		l++
	case "up", "k":
		l -= cols
	case "down", "j":
		l += cols
	case "home", "g":
		l = 0
	case "end", "G":
		l = explain.Layers - 1
	case "enter":
		if m.measured() {
			m.detail, m.off = true, 0
		}
		return m, nil
	}
	if l >= 0 && l < explain.Layers {
		m.layer = explain.Layer(l)
	}
	return m, nil
}

func (m Model) inputKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	in := *m.input // a copy: the model's is shared with its older copies
	m.input = &in
	switch msg.Type {
	case tea.KeyEsc:
		if in.live != nil {
			in.live(&m, "")
		}
		m.input = nil
		return m, nil
	case tea.KeyEnter:
		m.input = nil
		return m, in.done(&m, in.text)
	case tea.KeyBackspace:
		if r := []rune(in.text); len(r) > 0 {
			in.text = string(r[:len(r)-1])
		}
	case tea.KeyCtrlU:
		in.text = ""
	case tea.KeyRunes, tea.KeySpace:
		if len(in.text) < 2048 {
			in.text += clean.Text(string(msg.Runes))
		}
	}
	if in.live != nil {
		in.live(&m, in.text)
	}
	return m, nil
}

func (m *Model) switchTab(t tab) tea.Cmd {
	m.help, m.learning, m.detail, m.off = false, false, false, 0
	m.tab = t
	if t == tabMachine {
		return m.readSockets()
	}
	return nil
}

func (m *Model) again() tea.Cmd {
	switch {
	case m.opts.Replay != nil:
		m.say("a recording cannot be measured again", true)
	case m.paused:
		return m.pause()
	case m.watch != nil:
		m.at = -1
		select {
		case m.watch.again <- struct{}{}:
		default: // one is waiting already
		}
		m.say("checking every layer again", false)
	}
	return nil
}

func (m *Model) pause() tea.Cmd {
	if p := m.opts.Replay; p != nil {
		p.Pause(!p.Paused())
		return nil
	}
	if m.paused {
		m.at = -1
		return m.start()
	}
	if m.watch != nil {
		m.watch.cancel()
		m.watch, m.paused = nil, true
	}
	return nil
}

func (m *Model) askLoad() {
	t := m.target
	switch {
	case m.opts.Replay != nil:
		m.say("a recording cannot be measured again", true)
	case m.load != nil && m.load.Running:
		m.say("it is running: esc stops it", false)
	case !t.HTTP():
		m.say("only an http or https address can be downloaded from", true)
	case m.last.j.Layers[explain.HTTP].Status == explain.NotReached || m.last.j.Layers[explain.HTTP].Status == explain.Broken:
		m.say("there is nothing to download while the target does not work", true)
	default:
		m.question = &question{
			msg: fmt.Sprintf("Download from %s for %.0f seconds, %d MiB at most?", t.Host, probe.LoadTime.Seconds(), probe.LoadBytes>>20),
			yes: func(m *Model) tea.Cmd { return m.startLoad() },
		}
	}
}

func (m *Model) nextDemo() tea.Cmd {
	at := -1
	for i, d := range probe.DemoTargets {
		if t, err := target.Parse(d.Address); err == nil && t.Host == m.target.Host {
			at = i
		}
	}
	t, err := target.Parse(probe.DemoTargets[(at+1)%len(probe.DemoTargets)].Address)
	if err != nil {
		return nil
	}
	return m.follow(t)
}

func (m Model) handleMouse(msg tea.MouseMsg) (tea.Model, tea.Cmd) {
	left := msg.Button == tea.MouseButtonLeft
	press := msg.Action == tea.MouseActionPress
	switch {
	case m.question != nil || m.input != nil:
		return m, nil
	case press && msg.Button == tea.MouseButtonWheelUp:
		return m.handleKey(tea.KeyMsg{Type: tea.KeyUp})
	case press && msg.Button == tea.MouseButtonWheelDown:
		return m.handleKey(tea.KeyMsg{Type: tea.KeyDown})
	case m.timelineShown() && msg.Y == m.h-1 && left && (press || msg.Action == tea.MouseActionMotion):
		if pos, ok := m.timeline().PosAt(msg.X, m.w); ok {
			m.goTo(pos)
		}
		return m, nil
	case !press || !left:
		return m, nil
	case msg.Y == chrome.TabRow || msg.Y == chrome.TabRow+1:
		if i, ok := m.header().TabAt(msg.X, m.w); ok {
			return m, m.switchTab(tab(i))
		}
		return m, nil
	case m.help || m.learning || m.palette != nil || !m.measured():
		return m, nil
	}
	x, y := msg.X-1, msg.Y-chrome.Top // in the body
	switch m.tab {
	case tabOverview:
		if m.detail {
			return m, nil
		}
		if l, ok := m.layerAt(x, y); ok {
			if l == m.layer {
				return m.overviewKey("enter")
			}
			m.layer = l
		}
	case tabPath:
		if p := m.shown().r.Path; p != nil {
			clickRow(&m.hop, y-tableTop(), len(p.Hops), m.pathRows())
		}
	case tabNames:
		if d := m.shown().r.DNS; d != nil {
			clickRow(&m.step, y-m.answersHeight()-1-tableTop(), len(d.Walk), m.walkRows())
		}
	case tabMachine:
		clickRow(&m.sock, y-tableTop(), len(m.socketRows()), m.machineRows())
	}
	return m, nil
}

// tableTop is the first row of a table in its card: after the card's top
// and the column titles. A function, as the card style may change the top.
func tableTop() int { return widget.CardTop + 1 }

func clickRow(c *widget.Cursor, row, n, rows int) {
	if row >= 0 && row < rows && c.Offset+row < n {
		c.Pos = c.Offset + row
	}
}
