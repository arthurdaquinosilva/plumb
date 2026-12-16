package ui

import (
	"strings"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/plumb/internal/probe"
	"github.com/arthurdaquinosilva/plumb/internal/target"
	"github.com/arthurdaquinosilva/tuikit/chrome"
	"github.com/arthurdaquinosilva/tuikit/style"
	"github.com/arthurdaquinosilva/tuikit/widget"
)

// command is one thing the palette can do.
type command struct {
	name string
	keys string // as shown
	key  string // pressed, after going to tab
	tab  tab    // where the key works; -1 is anywhere
	do   func(*Model) tea.Cmd
}

const anywhere tab = -1

var commands = []command{
	{name: "Follow another address", keys: "t", key: "t", tab: anywhere},
	{name: "Check every layer again, now", keys: "r", key: "r", tab: anywhere},
	{name: "Busy: the delay while downloading (bufferbloat)", keys: "b", key: "b", tab: anywhere},
	{name: "Copy the verdict", keys: "y", key: "y", tab: anywhere},
	{name: "Why: the Learn page about this screen", keys: "w", key: "w", tab: anywhere},
	{name: "Pause or resume", keys: "space", key: " ", tab: anywhere},
	{name: "Rewind: one report back", keys: "[", key: "[", tab: anywhere},
	{name: "Rewind to where the verdict last changed", keys: "{", key: "{", tab: anywhere},
	{name: "Filter this machine's sockets", keys: "4 /", key: "/", tab: tabMachine},
	{name: "Go to Overview", keys: "1", key: "1", tab: anywhere},
	{name: "Go to Path: traceroute, loss, MTU", keys: "2", key: "2", tab: anywhere},
	{name: "Go to Names: DNS answers and the walk from the root", keys: "3", key: "3", tab: anywhere},
	{name: "Go to Machine: listening ports and connections", keys: "4", key: "4", tab: anywhere},
	{name: "Go to Learn", keys: "5", key: "5", tab: anywhere},
	{name: "All keys", keys: "?", key: "?", tab: anywhere},
	{name: "Quit", keys: "q", key: "q", tab: anywhere},
}

type palette struct {
	text string
	cur  widget.Cursor
}

// matches are the commands whose name holds every word typed, or whose key
// is what was typed; also the layers, and the demo's targets.
func (m Model) matches() []command {
	all := append([]command(nil), commands...)
	for l := range explain.Layer(explain.Layers) {
		all = append(all, command{name: "Details of " + l.String(), keys: "enter", do: func(m *Model) tea.Cmd {
			cmd := m.switchTab(tabOverview)
			m.layer, m.detail = l, m.measured()
			return cmd
		}})
	}
	if m.opts.Demo {
		all = append(all, command{name: "The demo's next target", keys: "n", key: "n", tab: anywhere})
		for _, d := range probe.DemoTargets {
			all = append(all, command{name: d.Address + ": " + d.About, keys: "demo", do: func(m *Model) tea.Cmd {
				t, err := target.Parse(d.Address)
				if err != nil {
					return nil
				}
				return m.follow(t)
			}})
		}
	}
	words := strings.Fields(strings.ToLower(m.palette.text))
	var out, exact []command
	for _, c := range all {
		ok := true
		for _, w := range words {
			ok = ok && strings.Contains(strings.ToLower(c.name), w)
		}
		switch {
		case m.palette.text != "" && c.keys == m.palette.text:
			exact = append(exact, c)
		case ok:
			out = append(out, c)
		}
	}
	return append(exact, out...)
}

func (m Model) paletteKey(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	p := *m.palette // a copy: the model's is shared with its older copies
	m.palette = &p
	list, rows := m.matches(), m.paletteRows()
	switch msg.Type {
	case tea.KeyEsc, tea.KeyCtrlP:
		m.palette = nil
	case tea.KeyUp, tea.KeyCtrlK:
		p.cur.Move(-1, len(list), rows)
	case tea.KeyDown, tea.KeyCtrlJ:
		p.cur.Move(1, len(list), rows)
	case tea.KeyPgUp:
		p.cur.Move(-rows, len(list), rows)
	case tea.KeyPgDown:
		p.cur.Move(rows, len(list), rows)
	case tea.KeyEnter:
		m.palette = nil
		if p.cur.Pos < len(list) {
			return m.do(list[p.cur.Pos])
		}
	case tea.KeyBackspace:
		if r := []rune(p.text); len(r) > 0 {
			p.text, p.cur = string(r[:len(r)-1]), widget.Cursor{}
		}
	case tea.KeyRunes, tea.KeySpace:
		p.text, p.cur = p.text+string(msg.Runes), widget.Cursor{}
	}
	return m, nil
}

// do carries out c, as pressing its key where it works would.
func (m Model) do(c command) (tea.Model, tea.Cmd) {
	m.help, m.learning = false, false
	if c.do != nil {
		cmd := c.do(&m)
		return m, cmd
	}
	var first tea.Cmd
	if c.tab != anywhere && m.tab != c.tab {
		first = m.switchTab(c.tab)
	}
	next, cmd := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(c.key)})
	return next, tea.Batch(first, cmd)
}

func (m Model) viewPalette(w, h int) string {
	list := m.matches()
	return widget.Table{
		Columns: []widget.Column{{ID: 0, Title: "COMMAND", Width: 20, Flex: true}, {ID: 1, Title: "KEY", Width: 6, Right: true, Prio: 1}},
		Rows:    len(list),
		Cursor:  m.palette.cur,
		Empty:   "No command has those words.",
		Above:   []string{style.S.Key.Render("› ") + style.S.Text.Render(m.palette.text) + cursor(), ""},
		Cell: func(i int, c widget.Column, sel bool) string {
			s, st := list[i].name, style.S.Text
			if c.ID == 1 {
				s, st = list[i].keys, style.S.Key
			}
			if sel {
				return s
			}
			return st.Render(s)
		},
	}.Render("Commands", style.S.Muted.Render("type some of its words"), w, h, true)
}

func cursor() string { return style.FG(style.C.Accent).Render("▏") }

// paletteRows is how many commands show at once.
func (m Model) paletteRows() int {
	_, bh := chrome.BodySize(m.w, m.h)
	return max(1, widget.TableRows(bh, 2))
}
