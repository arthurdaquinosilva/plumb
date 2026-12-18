package ui

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/x/ansi"
	"github.com/muesli/termenv"

	"github.com/arthurdaquinosilva/plumb/internal/conns"
	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/plumb/internal/probe"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
	"github.com/arthurdaquinosilva/tuikit/ansisvg"
	"github.com/arthurdaquinosilva/tuikit/chrome"
	"github.com/arthurdaquinosilva/tuikit/frametest"
	"github.com/arthurdaquinosilva/tuikit/style"
)

func key(k string) tea.KeyMsg {
	named := map[string]tea.KeyType{"enter": tea.KeyEnter, "esc": tea.KeyEsc, "end": tea.KeyEnd, "home": tea.KeyHome, "backspace": tea.KeyBackspace,
		"left": tea.KeyLeft, "right": tea.KeyRight, "up": tea.KeyUp, "down": tea.KeyDown, "ctrl+p": tea.KeyCtrlP, "tab": tea.KeyTab, "ctrl+u": tea.KeyCtrlU,
		"pgup": tea.KeyPgUp, "pgdown": tea.KeyPgDown}
	if t, ok := named[k]; ok {
		return tea.KeyMsg{Type: t}
	}
	if k == "space" {
		return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(" ")}
	}
	return tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune(k)}
}

// press sends keys. The commands they return are not run: what they would
// load is already in the model, or is tested elsewhere.
func press(m Model, keys ...string) Model {
	for _, k := range keys {
		next, _ := m.Update(key(k))
		m = next.(Model)
	}
	return m
}

var t0 = time.Date(2026, 12, 11, 15, 0, 0, 0, time.Local)

func parse(t testing.TB, s string) target.Target {
	t.Helper()
	tg, err := target.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return tg
}

// demoModel has followed a demo target for some checks.
func demoModel(t testing.TB, addr string, w, h int) Model {
	t.Helper()
	now := t0
	d := &probe.Demo{Now: func() time.Time { return now }}
	m := New(Options{Version: "test", Source: d, Now: func() time.Time { return now }, Target: parse(t, addr), Interval: 30 * time.Second,
		Rewind: 30 * time.Minute, Demo: true, Partial: "your programs only", Sockets: func(context.Context) ([]conns.Socket, error) { return conns.Demo(), nil }})
	t.Cleanup(m.Close)
	next, _ := m.Update(tea.WindowSizeMsg{Width: w, Height: h})
	m = next.(Model)
	m.sockets = conns.Demo()
	for i := range 24 {
		now = t0.Add(time.Duration(i) * 10 * time.Second)
		m.take(d.Report(m.target, 1+i/3, 5+i*5).Clean())
	}
	return m
}

// screens are the keys that reach every screen worth checking.
var screens = []struct{ name, keys string }{
	{"overview", "1"},
	{"detail-local", "1 home enter"},
	{"detail-dns", "1 home right enter"},
	{"detail-path", "1 home right right enter"},
	{"detail-tcp", "1 end left left enter"},
	{"detail-tls", "1 end left enter"},
	{"detail-http", "1 end enter"},
	{"detail-scrolled", "1 end enter end"},
	{"path", "2"},
	{"path-last", "2 end"},
	{"names", "3"},
	{"names-last", "3 end"},
	{"machine", "4"},
	{"machine-last", "4 end"},
	{"machine-filter", "4 / n o d e"},
	{"machine-none", "4 / z z z enter"},
	{"learn", "5"},
	{"learn-end", "5 end"},
	{"why", "1 w"},
	{"help", "?"},
	{"palette", "ctrl+p"},
	{"palette-find", "ctrl+p p a t h"},
	{"palette-none", "ctrl+p z z z"},
	{"address", "t e x a m p l e"},
	{"busy", "2 b"},
	{"paused", "space"},
	{"rewind", "[ [ ["},
	{"rewind-path", "2 [ [ ["},
}

var sizes = [][2]int{{70, 20}, {80, 24}, {100, 28}, {101, 33}, {120, 36}, {150, 42}, {220, 60}}

func TestEveryScreenFits(t *testing.T) {
	themes := style.Names()
	if testing.Short() {
		themes = themes[:1]
	}
	for _, cards := range style.CardStyles() {
		for _, theme := range themes {
			// Filled cards change the layout, not the colours: dark draws
			// them on a background, mono with borders at the filled sizes.
			if cards == style.Filled && theme != "dark" && theme != "mono" {
				continue
			}
			testScreensFit(t, cards, theme)
		}
	}
}

func testScreensFit(t *testing.T, cards, theme string) {
	t.Run(cards+"/"+theme, func(t *testing.T) {
		profile := termenv.TrueColor
		if theme == "mono" {
			profile = termenv.Ascii
		}
		frametest.WithCards(t, cards)
		frametest.WithTheme(t, theme, profile)
		for _, d := range probe.DemoTargets {
			for _, s := range sizes {
				base := demoModel(t, d.Address, s[0], s[1])
				for _, sc := range screens {
					name := fmt.Sprintf("%s %s %dx%d", d.Address, sc.name, s[0], s[1])
					frame := press(base, strings.Fields(sc.keys)...).View()
					frametest.Check(t, name, frame, s[0], s[1])
					if theme == "mono" {
						frametest.NoColour(t, name, frame)
					}
				}
			}
		}
	})
}

// Any size, however odd, and before anything is known.
func TestEverySize(t *testing.T) {
	for w := 1; w < 224; w += 7 {
		for h := 1; h < 64; h += 3 {
			m := demoModel(t, "shop.example", w, h)
			empty := New(Options{Now: func() time.Time { return t0 }})
			next, _ := empty.Update(tea.WindowSizeMsg{Width: w, Height: h})
			for _, sc := range screens {
				k := strings.Fields(sc.keys)
				press(m, k...).View()
				f := press(press(next.(Model), "esc"), k...).View()
				if w >= chrome.MinWidth && h >= chrome.MinHeight {
					frametest.Check(t, "empty "+sc.name, f, w, h)
				}
			}
		}
	}
}

// hostile is text that would break a terminal if it were drawn as it came.
const hostile = "\x1b[2J\x1b]0;owned\x07\u202eevil\x9b31m\n\r\tend"

func poison(v reflect.Value) {
	switch v.Kind() {
	case reflect.String:
		if v.CanSet() && v.Type() == reflect.TypeOf("") {
			v.SetString(v.String() + hostile)
		}
	case reflect.Pointer:
		if !v.IsNil() {
			poison(v.Elem())
		}
	case reflect.Struct:
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				poison(v.Field(i))
			}
		}
	case reflect.Slice:
		for i := range v.Len() {
			poison(v.Index(i))
		}
	}
}

func TestHostileText(t *testing.T) {
	frametest.WithTheme(t, "mono", termenv.Ascii)
	for _, d := range probe.DemoTargets {
		m := demoModel(t, d.Address, 150, 42)
		r := (&probe.Demo{Now: func() time.Time { return t0 }}).Report(m.target, 99, 5).Clean()
		poison(reflect.ValueOf(&r).Elem())
		m.take(r.Clean())
		m.sockets = []conns.Socket{{Proto: "tcp", State: "LISTEN", Name: hostile, PID: 3}}
		for _, sc := range screens {
			f := press(m, strings.Fields(sc.keys)...).View()
			frametest.Check(t, d.Address+" "+sc.name, f, 150, 42)
			if s := ansi.Strip(f); strings.ContainsAny(s, "\x1b\x07\u202e\r\t\u009b") || strings.Contains(f, "\x1b[2J") {
				t.Errorf("%s %s lets control characters through", d.Address, sc.name)
			}
		}
	}
}

// Every topic a finding can name has its page, and w opens there.
func TestLearnPages(t *testing.T) {
	titles := map[string]bool{}
	for _, p := range topics {
		titles[p.Title] = true
	}
	for _, w := range []int{70, 150} {
		for title := range titles {
			m := demoModel(t, "shop.example", w, 30)
			m.openLearn(title)
			first := ansi.Strip(strings.Split(m.learn.View(), "\n")[0])
			if !strings.HasPrefix(first, "● "+title[:12]) && !m.learn.AtBottom() {
				t.Errorf("%q opened at %q", title, first)
			}
		}
	}
	for _, d := range probe.DemoTargets {
		for _, f := range demoModel(t, d.Address, 120, 36).last.j.Findings {
			if !titles[f.Topic] {
				t.Errorf("%s: no page %q", d.Address, f.Topic)
			}
		}
	}
	for l := range explain.Layers {
		m := demoModel(t, "shop.example", 120, 36)
		m.layer, m.detail = explain.Layer(l), true
		if !titles[m.topic()] {
			t.Errorf("no page for layer %d", l)
		}
	}
}

func TestRewind(t *testing.T) {
	m := demoModel(t, "shop.example", 120, 36)
	m = press(m, "[", "[")
	if !m.rewound() || m.at != len(m.history)-3 {
		t.Fatalf("at %d of %d", m.at, len(m.history))
	}
	was := m.shown().r.Time
	m.take(m.last.r)
	if !m.shown().r.Time.Equal(was) {
		t.Error("the moment shown moved when a report came")
	}
	if m = press(m, "esc"); m.rewound() {
		t.Error("esc did not go back to live")
	}
	// A target that breaks and recovers leaves two marks.
	bad := m.last.r
	bad.TCP = &report.TCP{Chosen: -1, Attempts: []report.Attempt{{Addr: m.last.r.TCP.Attempts[0].Addr, Outcome: report.Refused}}}
	bad.TLS, bad.HTTP, bad.QUIC = nil, nil, nil
	good := m.last.r
	m.take(bad)
	m.take(good)
	n := len(m.changes())
	if n < 2 {
		t.Fatalf("%d changes", n)
	}
	if m = press(m, "{"); m.shown().j.Status != explain.Broken {
		t.Errorf("{ { went to %v", m.shown().j.Status)
	}
}

func TestRewindForgets(t *testing.T) {
	m := demoModel(t, "shop.example", 120, 36)
	r := m.last.r
	m = press(m, "[")
	for i := range maxPast + 50 {
		r.Time = r.Time.Add(10 * time.Millisecond)
		_ = i
		m.take(r)
	}
	if len(m.history) != maxPast {
		t.Errorf("%d kept", len(m.history))
	}
	r.Time = r.Time.Add(time.Hour)
	m.take(r)
	if len(m.history) > 1 {
		t.Errorf("%d kept after an hour", len(m.history))
	}
}

// Under -4, the header says so, and a name with only IPv6 addresses gets a
// TCP card that says why nothing was tried.
func TestOnlyOneFamily(t *testing.T) {
	m := demoModel(t, "shop.example", 120, 36)
	r := m.last.r
	r.Only, r.DNS.Addrs = 4, []netip.Addr{netip.MustParseAddr("2001:db8::1")}
	r.Path, r.TCP, r.TLS, r.HTTP, r.QUIC, r.MTU = nil, nil, nil, nil, nil, nil
	m.take(r)
	for _, s := range sizes {
		next, _ := m.Update(tea.WindowSizeMsg{Width: s[0], Height: s[1]})
		frametest.Check(t, fmt.Sprintf("-4 %dx%d", s[0], s[1]), next.(Model).View(), s[0], s[1])
	}
	v := ansi.Strip(m.View())
	for _, want := range []string{"IPv4 only", "no IPv4", "no IPv4 address, and -4 asks for IPv4 only"} {
		if !strings.Contains(v, want) {
			t.Errorf("no %q in\n%s", want, v)
		}
	}
}

// Reports of a target no longer followed are dropped.
func TestFollowAnother(t *testing.T) {
	m := demoModel(t, "shop.example", 120, 36)
	next, _ := m.Update(startMsg{})
	m = next.(Model)
	old := m.watch
	m = press(m, "t")
	for _, r := range "expired.example" {
		m = press(m, string(r))
	}
	m = press(m, "enter")
	if m.target.Host != "expired.example" || m.measured() {
		t.Fatalf("follows %s", m.target.Host)
	}
	next, _ = m.Update(reportMsg{from: old, r: demoModel(t, "shop.example", 80, 24).last.r})
	if next.(Model).measured() {
		t.Error("took a report of the old target")
	}
	msg := m.watch.next()()
	next, _ = m.Update(msg)
	if got := next.(Model); got.last.r.Target.Host != "expired.example" {
		t.Errorf("%T of %s", msg, got.last.r.Target.Host)
	}
}

func TestBadAddress(t *testing.T) {
	m := press(New(Options{Now: func() time.Time { return t0 }}), "h", "t", "t", "p", ":", "/", "/", "enter")
	if m.target.Host != "" || !m.statusErr {
		t.Errorf("%+v %q", m.target, m.status)
	}
}

// Nothing is downloaded without a yes.
func TestBusyAsks(t *testing.T) {
	m := press(demoModel(t, "shop.example", 120, 36), "b")
	if m.question == nil || m.load != nil {
		t.Fatal("it did not ask")
	}
	if n := press(m, "n"); n.load != nil || n.question != nil {
		t.Error("n did not mean no")
	}
	if y := press(m, "y"); y.load == nil || !y.load.Running {
		t.Error("y did not start it")
	}
	if m := press(demoModel(t, "stopped.example:8080", 120, 36), "b"); m.question != nil {
		t.Error("offers to download from what does not work")
	}
}

func TestMouse(t *testing.T) {
	for _, cards := range style.CardStyles() {
		t.Run(cards, func(t *testing.T) {
			frametest.WithCards(t, cards)
			testMouse(t)
		})
	}
}

func testMouse(t *testing.T) {
	for _, s := range sizes {
		m := demoModel(t, "shop.example", s[0], s[1])
		click := func(x, y int) Model {
			next, _ := m.Update(tea.MouseMsg{X: x, Y: y, Action: tea.MouseActionPress, Button: tea.MouseButtonLeft})
			return next.(Model)
		}
		// Where a layer's name is drawn is where a click chooses it.
		for l := range explain.Layer(explain.Layers) {
			found := false
			for y, line := range strings.Split(ansi.Strip(m.View()), "\n") {
				if y < chrome.Top+m.layout().happH {
					continue
				}
				for x := range []rune(line) {
					rest := string([]rune(line)[x:])
					if strings.HasPrefix(rest, " "+l.String()+" ") && !found {
						found = true
						if got := click(x+1, y).layer; got != l {
							t.Errorf("%v: a click on %v at %d,%d chose %v", s, l, x, y, got)
						}
					}
				}
			}
			if !found {
				t.Errorf("%v: %v is not on screen", s, l)
			}
		}
		m = press(m, "2")
		for y, line := range strings.Split(ansi.Strip(m.View()), "\n") {
			if strings.HasPrefix(strings.TrimLeft(line, " │"), "3  ") {
				if got := click(5, y).hop.Pos; got != 2 {
					t.Errorf("%v: a click on hop 3 chose %d", s, got+1)
				}
				break
			}
		}
	}
}

func TestSocketsError(t *testing.T) {
	m := demoModel(t, "shop.example", 120, 36)
	next, _ := m.Update(socketsMsg{err: errors.New("lsof: \x1b[2Jno")})
	if v := ansi.Strip(press(next.(Model), "4").View()); !strings.Contains(v, "could not be read: lsof: no") {
		t.Error(v)
	}
}

// TestDumpFrames prints every screen in mono at three sizes when
// TUIKIT_DUMP is set (make frames).
func TestDumpFrames(t *testing.T) {
	if os.Getenv(frametest.DumpEnv) == "" {
		t.Skip("set TUIKIT_DUMP=1 to print them")
	}
	frametest.WithTheme(t, "mono", termenv.Ascii)
	for _, s := range [][2]int{{70, 20}, {120, 36}, {220, 60}} {
		for _, sc := range screens {
			frametest.Check(t, sc.name, press(demoModel(t, "lossy.example", s[0], s[1]), strings.Fields(sc.keys)...).View(), s[0], s[1])
		}
	}
}

// TestScreenshots writes docs/*.svg when PLUMB_SCREENSHOTS names a
// directory (make screenshots).
func TestScreenshots(t *testing.T) {
	dir := os.Getenv("PLUMB_SCREENSHOTS")
	if dir == "" {
		t.Skip("set PLUMB_SCREENSHOTS=dir to write them")
	}
	frametest.WithTheme(t, "dark", termenv.TrueColor)
	for _, sh := range []struct{ file, title, addr, keys string }{
		{"overview", "plumb: every layer of a connection", "shop.example", "1"},
		{"broken", "plumb: an expired certificate", "expired.example", "1"},
		{"detail", "plumb: what is wrong with a certificate", "expired.example", "1 enter"},
		{"path", "plumb: the path, hop by hop", "lossy.example", "2"},
		{"names", "plumb: the walk from the root", "shop.example", "3 down down"},
		{"machine", "plumb: this machine's ports and connections", "shop.example", "4"},
		{"rewind", "plumb: rewind", "far.example", "1 [ [ [ ["},
		{"palette", "plumb: commands", "shop.example", "ctrl+p p a t h"},
		{"learn", "plumb: learn", "shop.example", "5"},
	} {
		v := press(demoModel(t, sh.addr, 150, 42), strings.Fields(sh.keys)...).View()
		if err := os.WriteFile(filepath.Join(dir, sh.file+".svg"), []byte(ansisvg.Render(v, ansisvg.Options{Title: sh.title})), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
