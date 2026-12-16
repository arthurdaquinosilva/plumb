package ui

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/muesli/termenv"

	"github.com/arthurdaquinosilva/plumb/internal/probe"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/tuikit/frametest"
)

// fuzzScreens draw every part of a report: few, for speed.
var fuzzScreens = []string{"1", "1 home enter", "1 home right enter", "1 home right right enter", "1 end left left enter", "1 end left enter", "1 end enter", "2", "3"}

// A recording may hold anything: every screen draws whatever report it
// gives, at the size it should.
func FuzzRender(f *testing.F) {
	for _, d := range probe.DemoTargets[:2] {
		b, _ := json.Marshal(demoModel(f, d.Address, 80, 24).last.r)
		f.Add(b)
	}
	frametest.WithTheme(f, "mono", termenv.Ascii)
	base := demoModel(f, "shop.example", 100, 30)
	f.Fuzz(func(t *testing.T, b []byte) {
		var r report.Report
		if json.Unmarshal(b, &r) != nil || r.Target.Host == "" {
			return
		}
		m := base
		m.history = nil
		m.take(r.Clean())
		for _, keys := range fuzzScreens {
			frametest.Check(t, keys, press(m, strings.Fields(keys)...).View(), 100, 30)
		}
	})
}
