// Package ui is plumb's terminal interface: views of a report and of what
// package explain says about it, built from tuikit. It never waits for the
// network: measuring happens elsewhere, and arrives as messages.
package ui

import (
	"context"
	"slices"
	"time"

	"github.com/charmbracelet/bubbles/viewport"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/arthurdaquinosilva/plumb/internal/config"
	"github.com/arthurdaquinosilva/plumb/internal/conns"
	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/plumb/internal/probe"
	"github.com/arthurdaquinosilva/plumb/internal/record"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
	"github.com/arthurdaquinosilva/tuikit/chrome"
	"github.com/arthurdaquinosilva/tuikit/style"
	"github.com/arthurdaquinosilva/tuikit/widget"
)

// The logo: "plumb" drawn two rows tall with half blocks, glowing like an
// ember at the left and cooling to a dark orange at the right. No theme has
// these colours, so they are chosen here, darker on a light background; the
// mono theme gets its own plain one.
var logo = chrome.Logo{
	Rows: [2][]string{
		{"█▀█", "█  ", "█ █", "█▀▄▀█", "█▄▄"},
		{"█▀▀", "█▄▄", "█▄█", "█ ▀ █", "█▄█"},
	},
	Colors: func() []lipgloss.Color {
		switch {
		case style.Mono():
			return []lipgloss.Color{style.C.Orange}
		case style.Current() == "light":
			return []lipgloss.Color{"#e04a1f", "#9a3a0c"}
		}
		return []lipgloss.Color{"#ff7043", "#b83e0b"}
	},
}

type tab int

const (
	tabOverview tab = iota
	tabPath
	tabNames
	tabMachine
	tabLearn
)

var tabs = []chrome.Tab{{Name: "Overview", Short: "Over"}, {Name: "Path", Short: "Path"}, {Name: "Names", Short: "Names"}, {Name: "Machine", Short: "Mach"}, {Name: "Learn", Short: "Learn"}}

// Options are what the UI starts with.
type Options struct {
	Version string
	Source  probe.Source
	// Target is followed at once. Without a host, the UI asks for one.
	Target   target.Target
	Interval time.Duration // between checks
	Rewind   time.Duration // how much of the past to keep; 0 is none
	Session  config.State
	Replay   *record.Player // the Source, when it is a recording
	Demo     bool
	// Sockets lists this machine's; Partial says what is missing from it.
	Sockets func(context.Context) ([]conns.Socket, error)
	Partial string
	Now     func() time.Time
	// Copy puts text on the clipboard.
	Copy func(string)
}

// past is one report, and how it was judged.
type past struct {
	r report.Report
	j explain.Judgement
}

// maxPast bounds the memory rewind takes: a report is some 20 KB.
const maxPast = 2000

// Model is the state of the UI.
type Model struct {
	opts Options
	ctx  context.Context
	stop context.CancelFunc
	w, h int

	target  target.Target
	watch   *watching
	last    past   // the newest report
	history []past // older ones and the newest, when rewind is on
	at      int    // the one shown while rewound, or -1 for the present
	paused  bool

	tab      tab
	layer    explain.Layer // the focused card
	detail   bool          // its details are open
	off      int           // how far they are scrolled
	hop      widget.Cursor
	step     widget.Cursor
	sock     widget.Cursor
	learn    viewport.Model
	learning bool // a Learn page over another view
	help     bool
	helpOff  int
	palette  *palette
	question *question
	input    *input

	sockets    []conns.Socket
	socketsErr error
	filter     string

	load       *report.Load
	loadCancel context.CancelFunc
	loads      chan report.Load

	status    string
	statusErr bool
	statusEnd time.Time
}

// watching is one run of the source: changing the target ends it and
// starts another, whose messages are told apart by the pointer.
type watching struct {
	cancel context.CancelFunc
	ch     chan report.Report
	again  chan struct{}
}

type question struct {
	msg string
	yes func(*Model) tea.Cmd
}

type input struct {
	label, text string
	done        func(*Model, string) tea.Cmd // at enter
	live        func(*Model, string)         // at each key
}

// New returns a model ready to run.
func New(o Options) Model {
	if o.Now == nil {
		o.Now = time.Now
	}
	m := Model{opts: o, at: -1, layer: explain.Local, learn: viewport.New(0, 0), target: o.Target}
	m.ctx, m.stop = context.WithCancel(context.Background())
	if i := slices.Index(config.Tabs, o.Session.Tab); i >= 0 {
		m.tab = tab(i)
	}
	if o.Target.Host == "" && o.Replay == nil {
		m.askTarget()
	}
	return m
}

// Session is what to remember for the next run.
func (m Model) Session() config.State { return config.State{Tab: config.Tabs[m.tab]} }

// Close ends all that the model started.
func (m Model) Close() { m.stop() }

type (
	reportMsg struct {
		from *watching
		r    report.Report
		all  []report.Report // earlier ones that were waiting too
	}
	socketsMsg struct {
		all []conns.Socket
		err error
	}
	loadMsg    report.Load
	startMsg   struct{}
	refreshMsg struct{}
)

// Init implements tea.Model.
func (m Model) Init() tea.Cmd {
	return tea.Batch(func() tea.Msg { return startMsg{} }, m.readSockets(), tick())
}

// tick refreshes what changes by itself: the socket list, and a status that
// has been shown long enough.
func tick() tea.Cmd {
	return tea.Tick(3*time.Second, func(time.Time) tea.Msg { return refreshMsg{} })
}

func (m Model) readSockets() tea.Cmd {
	if m.opts.Sockets == nil {
		return nil
	}
	ctx, read := m.ctx, m.opts.Sockets
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		s, err := read(ctx)
		return socketsMsg{s, err}
	}
}

// start follows the target from now on.
func (m *Model) start() tea.Cmd {
	if m.watch != nil {
		m.watch.cancel()
		m.watch = nil
	}
	if m.target.Host == "" && m.opts.Replay == nil {
		return nil
	}
	ctx, cancel := context.WithCancel(m.ctx)
	w := &watching{cancel: cancel, ch: make(chan report.Report, 64), again: make(chan struct{}, 1)}
	m.watch, m.paused = w, false
	src, t := m.opts.Source, m.target
	go func() {
		defer close(w.ch)
		src.Watch(ctx, t, w.again, func(r report.Report) {
			select {
			case w.ch <- r:
			case <-ctx.Done():
			}
		})
	}()
	return w.next()
}

// next waits for a report, and takes along those that came with it.
func (w *watching) next() tea.Cmd {
	return func() tea.Msg {
		r, ok := <-w.ch
		if !ok {
			return nil
		}
		msg := reportMsg{from: w}
		for {
			r = r.Clean() // here, not in Update: it takes a moment
			select {
			case more, ok := <-w.ch:
				if ok {
					msg.all = append(msg.all, r)
					r = more
					continue
				}
			default:
			}
			msg.r = r
			return msg
		}
	}
}

// follow changes the target.
func (m *Model) follow(t target.Target) tea.Cmd {
	m.target, m.last, m.history, m.at = t, past{}, nil, -1
	m.detail, m.hop, m.step, m.load = false, widget.Cursor{}, widget.Cursor{}, nil
	m.layer = explain.Local
	m.endLoad()
	if m.tab == tabMachine || m.tab == tabLearn {
		m.tab = tabOverview
	}
	return m.start()
}

// take adds a report, the newest there is.
func (m *Model) take(r report.Report) {
	if m.opts.Replay != nil {
		m.target = r.Target
	}
	if m.load != nil && m.opts.Replay == nil {
		r.Load = m.load
	}
	p := past{r, explain.Judge(&r, r.Time)}
	was := m.last.j.Status
	m.last = p
	// When something goes wrong, the focus moves to where.
	if s := p.j.Status; s != was && s > explain.Fine && len(p.j.Findings) > 0 && !m.detail {
		m.layer = p.j.Findings[0].Layer
	}
	if m.opts.Rewind <= 0 {
		return
	}
	// While rewound, the moment shown keeps its place.
	m.history = append(m.history, p)
	drop := max(0, len(m.history)-maxPast)
	for drop < len(m.history)-1 && p.r.Time.Sub(m.history[drop].r.Time) > m.opts.Rewind {
		drop++
	}
	if drop > 0 {
		m.history = slices.Delete(m.history, 0, drop)
		if m.at >= 0 {
			m.at = max(0, m.at-drop)
		}
	}
}

// shown is the report on screen: the newest, or one of the past.
func (m *Model) shown() *past {
	if m.at >= 0 && m.at < len(m.history) {
		return &m.history[m.at]
	}
	return &m.last
}

func (m Model) rewound() bool { return m.at >= 0 && m.at < len(m.history) }

// measured reports whether there is anything to show.
func (m Model) measured() bool { return m.last.r.Target.Host != "" }

// Update implements tea.Model.
func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		m.sizeLearn()
	case startMsg:
		return m, m.start()
	case reportMsg:
		if msg.from != m.watch {
			return m, nil // of a target that is no longer followed
		}
		for _, r := range msg.all {
			m.take(r)
		}
		m.take(msg.r)
		return m, m.watch.next()
	case socketsMsg:
		m.sockets, m.socketsErr = msg.all, msg.err
	case refreshMsg:
		if m.tab == tabMachine && !m.rewound() {
			return m, tea.Batch(tick(), m.readSockets())
		}
		return m, tick()
	case loadMsg:
		return m, m.loadStep(report.Load(msg))
	case tea.KeyMsg:
		return m.handleKey(msg)
	case tea.MouseMsg:
		return m.handleMouse(msg)
	}
	return m, nil
}

func (m *Model) say(s string, bad bool) {
	m.status, m.statusErr, m.statusEnd = s, bad, m.opts.Now().Add(5*time.Second)
}

func (m *Model) endLoad() {
	if m.loadCancel != nil {
		m.loadCancel()
		m.loadCancel = nil
	}
	m.loads = nil
}

// startLoad measures the delay while downloading.
func (m *Model) startLoad() tea.Cmd {
	m.endLoad()
	ctx, cancel := context.WithCancel(m.ctx)
	ch := make(chan report.Load, 8)
	m.loadCancel, m.loads, m.load = cancel, ch, &report.Load{Running: true}
	src, t := m.opts.Source, m.target
	go func() {
		defer close(ch)
		src.Load(ctx, t, func(l report.Load) {
			select {
			case ch <- l:
			case <-ctx.Done():
			}
		})
	}()
	m.tab, m.detail = tabPath, false
	return nextLoad(ch)
}

func nextLoad(ch chan report.Load) tea.Cmd {
	return func() tea.Msg {
		if l, ok := <-ch; ok {
			return loadMsg(l)
		}
		return nil
	}
}

func (m *Model) loadStep(l report.Load) tea.Cmd {
	if m.loads == nil {
		return nil // it was given up
	}
	m.load = &l
	if l.Running {
		return nextLoad(m.loads)
	}
	m.endLoad()
	if l.Err != "" {
		m.say("load: "+l.Err, true)
	}
	r := m.last.r
	r.Load = &l
	r = r.Clean()
	m.load = r.Load
	m.last = past{r, explain.Judge(&r, r.Time)}
	return nil
}
