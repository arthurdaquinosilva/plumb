package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/clean"
	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/plumb/internal/record"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// runRecord is plumb record: the measurements of an address, into a file,
// until interrupted or for a while. It says on stderr how each check went.
func runRecord(c options, stderr io.Writer) int {
	t, err := target.Parse(c.address)
	if err != nil {
		fmt.Fprintln(stderr, "plumb:", clean.Text(err.Error()))
		return 2
	}
	l, done, err := c.live(stderr)
	if err != nil {
		fmt.Fprintln(stderr, "plumb:", err)
		return 2
	}
	defer done()
	w, err := record.Create(c.record, record.Header{Plumb: version, Started: time.Now(), Target: t.String()})
	if err != nil {
		fmt.Fprintln(stderr, "plumb:", err)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if c.duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.duration)
		defer cancel()
	}
	fmt.Fprintf(stderr, "recording %s to %s; ctrl+c stops\n", t, c.record)
	n, check := 0, 0
	record.Recorder{Source: l, W: w}.Watch(ctx, t, nil, func(r report.Report) {
		n++
		if r.Done && r.Check != check {
			check = r.Check
			cr := r.Clean()
			j := explain.Judge(&cr, cr.Time)
			fmt.Fprintf(stderr, "%s  check %d  %s  %s\n", cr.Time.Local().Format("15:04:05"), check, j.Status, j.Summary)
		}
	})
	if err := w.Close(); err != nil {
		fmt.Fprintln(stderr, "plumb:", err)
		return 1
	}
	fmt.Fprintf(stderr, "%d measurements in %s\n", n, c.record)
	return 0
}
