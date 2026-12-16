package ui

import (
	"github.com/charmbracelet/lipgloss"

	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/tuikit/style"
)

// What colours mean in plumb, in every theme. A verdict is green (fine),
// yellow (works, with something to know) or red (broken); the accent marks
// what cannot be told. The phases of a request have a hue each, kept
// wherever time is shown: purple for DNS, cyan for TCP, blue for TLS, orange
// for waiting on the server, teal for the download. Views use these names,
// which follow the theme through style.OnChange.
var (
	colDNS, colTCP, colTLS, colWait, colDownload lipgloss.Color
	colDelay                                     lipgloss.Color // of the path: the network's, like TCP's
)

func init() {
	style.OnChange(func() {
		c := style.C
		colDNS, colTCP, colTLS, colWait, colDownload = c.Purple, c.Cyan, c.Blue, c.Orange, c.Teal
		colDelay = colTCP
	})
}

func statusColor(s explain.Status) lipgloss.Color {
	switch s {
	case explain.Fine:
		return style.C.Green
	case explain.Warn:
		return style.C.Yellow
	case explain.Broken:
		return style.C.Red
	case explain.Unknown:
		return style.C.Accent
	}
	return style.C.Faint
}

// mark stands for a status. Each is a shape of its own, for mono.
func mark(s explain.Status) string {
	glyph := map[explain.Status]string{explain.Pending: "·", explain.NotAsked: "–", explain.NotReached: "○", explain.Fine: "●",
		explain.Unknown: "?", explain.Warn: "▲", explain.Broken: "◆"}[s]
	return style.FG(statusColor(s)).Render(glyph)
}

func sep() string { return style.S.Faint.Render("  ·  ") }
