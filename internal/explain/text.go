package explain

import (
	"strings"

	"github.com/arthurdaquinosilva/tuikit/format"
)

// marks are the statuses as single characters.
var marks = map[Status]string{Pending: "·", NotAsked: "–", NotReached: "○", Fine: "●", Unknown: "?", Warn: "▲", Broken: "◆"}

// Text writes a judgement without the UI, in lines of at most w cells.
func Text(j Judgement, w int) string {
	var b strings.Builder
	para := func(indent, s string) {
		for _, l := range format.Wrap(s, max(w-len(indent), 20)) {
			b.WriteString(indent + l + "\n")
		}
	}
	if len(j.Findings) == 0 || j.Findings[0].Title != j.Summary {
		para("", j.Summary)
		b.WriteString("\n")
	}
	for l, v := range j.Layers {
		s := v.Headline
		if v.Note != "" {
			s += ", " + v.Note
		}
		b.WriteString("  " + marks[v.Status] + " " + format.Truncate(Layer(l).String()+strings.Repeat(" ", 7-len(Layer(l).String()))+s, w-4) + "\n")
	}
	for _, f := range j.Findings {
		b.WriteString("\n")
		for i, l := range format.Wrap(f.Title, max(w-4, 20)) {
			lead := "  " + marks[f.Status] + " "
			if i > 0 {
				lead = "    "
			}
			b.WriteString(lead + l + "\n")
		}
		para("    ", f.Detail)
	}
	return b.String()
}
