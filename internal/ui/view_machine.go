package ui

import (
	"fmt"
	"strings"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/clean"
	"github.com/arthurdaquinosilva/plumb/internal/conns"
	"github.com/arthurdaquinosilva/tuikit/chrome"
	"github.com/arthurdaquinosilva/tuikit/layout"
	"github.com/arthurdaquinosilva/tuikit/style"
	"github.com/arthurdaquinosilva/tuikit/widget"
)

func ttlTime(s uint32) time.Duration { return time.Duration(s) * time.Second }

// socketRows are the sockets that match the filter.
func (m Model) socketRows() []conns.Socket {
	words := strings.Fields(strings.ToLower(m.filter))
	if len(words) == 0 {
		return m.sockets
	}
	var out []conns.Socket
	for _, s := range m.sockets {
		text := strings.ToLower(strings.Join([]string{s.Name, fmt.Sprint(s.PID), s.Proto, s.Local.String(), s.Remote.String(), s.State, stateText(s)}, " "))
		ok := true
		for _, w := range words {
			ok = ok && strings.Contains(text, w)
		}
		if ok {
			out = append(out, s)
		}
	}
	return out
}

func (m Model) machineHeights() (table, card int) {
	_, h := chrome.BodySize(m.w, m.h)
	if h < 20 {
		return h, 0
	}
	return h - 7 - layout.GapY, 7
}

func (m Model) machineRows() int {
	h, _ := m.machineHeights()
	return max(1, widget.TableRows(h, 0))
}

func (m Model) viewMachine(w, h int) string {
	rows := m.socketRows()
	th, ch := m.machineHeights()
	listening := 0
	for _, s := range rows {
		if s.Listening() {
			listening++
		}
	}
	cur := m.sock
	cur.Pos = max(0, min(cur.Pos, len(rows)-1))
	cur.Scroll(len(rows), m.machineRows())
	empty := "No socket matches the filter."
	switch {
	case m.socketsErr != nil:
		empty = "They could not be read: " + clean.Text(m.socketsErr.Error())
	case m.opts.Sockets == nil:
		empty = "A recording does not hold this machine's sockets."
	case len(m.sockets) == 0:
		empty = "Reading…"
	}
	info := style.S.Subtle.Render(fmt.Sprint(listening)) + style.S.Muted.Render(" wait for others") + sep() +
		style.S.Subtle.Render(fmt.Sprint(len(rows)-listening)) + style.S.Muted.Render(" connected")
	t := widget.Table{
		Columns: []widget.Column{
			{ID: 0, Title: "PORT", Width: 5, Right: true},
			{ID: 1, Title: "", Width: 3, Prio: 4},
			{ID: 2, Title: "PROGRAM", Width: 16},
			{ID: 3, Title: "PID", Width: 6, Right: true, Prio: 3},
			{ID: 4, Title: "WITH", Width: 24, Flex: true},
			{ID: 5, Title: "STATE", Width: 12, Prio: 2},
		},
		Rows: len(rows), Cursor: cur, Empty: empty,
		Cell: func(i int, c widget.Column, sel bool) string {
			s := rows[i]
			v, st := "", style.S.Subtle
			switch c.ID {
			case 0:
				v, st = fmt.Sprint(s.Local.Port()), style.S.Text
			case 1:
				v, st = s.Proto, style.S.Muted
			case 2:
				if v, st = clean.Limited(s.Name, 40), style.S.Text; v == "" {
					v, st = "another user's", style.S.Faint
				}
			case 3:
				if s.PID > 0 {
					v = fmt.Sprint(s.PID)
				}
				st = style.S.Muted
			case 4:
				v = s.Remote.String()
				if s.Listening() {
					v = reachText(s)
					if s.Reach() == conns.Machine {
						st = style.S.Muted
					}
				} else if !s.Remote.IsValid() {
					v = ""
				}
			case 5:
				v, st = strings.ToLower(strings.ReplaceAll(s.State, "_", " ")), style.S.Muted
				if s.State == "CLOSE_WAIT" || s.State == "SYN_SENT" {
					st = style.FG(style.C.Yellow)
				}
			}
			if sel {
				return v
			}
			return st.Render(v)
		},
	}
	title := "This machine"
	table := t.Render(title, info, w, th, true)
	if ch == 0 {
		return table
	}
	body := []string{style.S.Muted.Render(m.opts.Partial)}
	if len(rows) > 0 {
		body = append(wrapped(stateText(rows[cur.Pos]), widget.CardInner(w)), "", style.S.Faint.Render(m.opts.Partial))
	}
	return layout.Stack(table, widget.Card("What it means", "", body, w, ch, false))
}

func reachText(s conns.Socket) string {
	switch s.Reach() {
	case conns.Machine:
		return "this machine only"
	case conns.Interface:
		return "who reaches " + s.Local.Addr().String()
	}
	return "anyone who reaches this machine"
}

// stateText explains a socket in a sentence or two.
func stateText(s conns.Socket) string {
	name := clean.Limited(s.Name, 40)
	if name == "" {
		name = "A program"
	}
	port := s.Local.Port()
	if s.Listening() {
		if s.Proto == "udp" {
			return fmt.Sprintf("%s takes UDP packets on port %d, from %s. UDP has no connections, so nothing says with whom it talks.", name, port, strings.Replace(reachText(s), "who reaches", "whoever reaches", 1))
		}
		switch s.Reach() {
		case conns.Machine:
			return fmt.Sprintf("%s accepts connections on port %d from programs on this machine only: it listens on the loopback address.", name, port)
		case conns.Interface:
			return fmt.Sprintf("%s accepts connections on port %d, from whoever can reach %s. A firewall may allow fewer.", name, port, s.Local.Addr())
		}
		return fmt.Sprintf("%s accepts connections on port %d on every address of this machine: anyone on the same network can try, unless a firewall stops them. If only this machine needs it, have it listen on 127.0.0.1.", name, port)
	}
	if s.Proto == "udp" {
		return fmt.Sprintf("%s exchanges UDP packets with %s; on port 443 that is usually HTTP/3.", name, s.Remote)
	}
	switch s.State {
	case "ESTABLISHED":
		return fmt.Sprintf("%s is connected to %s. Both sides may send.", name, s.Remote)
	case "SYN_SENT":
		return fmt.Sprintf("%s asked %s for a connection and waits for an answer. If this stays, the packets are dropped on the way.", name, s.Remote)
	case "CLOSE_WAIT":
		return fmt.Sprintf("%s ended its side, and %s has not closed its own. Many of these, growing in number, are a leak in the program.", s.Remote, name)
	case "TIME_WAIT":
		return "The connection is closed. The system keeps the address pair for a minute or so, so that late packets do not end up in a new connection. Normal, even in thousands."
	case "FIN_WAIT_1", "FIN_WAIT_2", "CLOSING", "LAST_ACK":
		return fmt.Sprintf("The connection with %s is closing: one side said it is done, and the other has yet to finish.", s.Remote)
	case "SYN_RECV", "SYN_RCVD", "SYN_RECEIVED":
		return fmt.Sprintf("%s asked for a connection, and its last confirmation has not arrived.", s.Remote)
	}
	return fmt.Sprintf("%s, with %s.", name, s.Remote)
}
