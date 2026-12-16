package main

import (
	"fmt"
	"io"
	"runtime"

	"github.com/arthurdaquinosilva/plumb/internal/probe"
)

// doctor says what plumb can measure on this machine. It sends nothing.
func doctor(w io.Writer) int {
	fmt.Fprintf(w, "plumb %s on %s/%s, as an ordinary user\n\n", version, runtime.GOOS, runtime.GOARCH)
	for _, a := range probe.Abilities() {
		mark := "●"
		switch {
		case !a.OK && a.Optional:
			mark = "–"
		case !a.OK:
			mark = "◆"
		}
		fmt.Fprintf(w, "  %s %-24s %s\n", mark, a.Name, a.Detail)
	}
	fmt.Fprintln(w, "\nNothing was sent. plumb why ADDRESS checks a real address.")
	return 0
}
