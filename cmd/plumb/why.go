package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/clean"
	"github.com/arthurdaquinosilva/plumb/internal/explain"
	"github.com/arthurdaquinosilva/plumb/internal/probe"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// The exit statuses of plumb why.
const (
	whyFine   = 0 // it works, perhaps with something worth knowing
	whyWrong  = 1 // something is broken
	whyNoIdea = 2 // plumb cannot tell, or was asked wrongly
)

// exitFor is the status for a judgement.
func exitFor(s explain.Status) int {
	switch s {
	case explain.Fine, explain.Warn:
		return whyFine
	case explain.Broken:
		return whyWrong
	}
	return whyNoIdea
}

func runWhy(c options, stdout, stderr io.Writer) int {
	t, err := target.Parse(c.address)
	if err != nil {
		fmt.Fprintln(stderr, "plumb:", clean.Text(err.Error()))
		return whyNoIdea
	}
	var src probe.Source
	if c.demo {
		src = &probe.Demo{Quick: true}
	} else {
		l, done, err := c.live(stderr)
		if err != nil {
			fmt.Fprintln(stderr, "plumb:", err)
			return whyNoIdea
		}
		defer done()
		src = l
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	r := src.Once(ctx, t)
	if c.busy && ctx.Err() == nil {
		src.Load(ctx, t, func(l report.Load) {
			if !l.Running {
				r.Load = &l
			}
		})
	}
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "plumb: interrupted")
		return whyNoIdea
	}
	r = r.Clean()
	j := explain.Judge(&r, r.Time)
	if c.json {
		e := json.NewEncoder(stdout)
		e.SetIndent("", "  ")
		e.Encode(struct {
			Status   string            `json:"status"`
			Verdict  explain.Judgement `json:"verdict"`
			Measured report.Report     `json:"measured"`
		}{j.Status.String(), j, r})
	} else {
		fmt.Fprintf(stdout, "%s · %s\n\n%s", r.Target.String(), r.Time.Local().Format(time.DateTime), explain.Text(j, 100))
	}
	return exitFor(j.Status)
}
