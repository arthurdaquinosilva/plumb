package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	c, err := Parse(strings.NewReader("interval = \"10s\" # often\ntheme='light'\ncards = \"filled\"\nmouse = false\ntab = \"path\"\npath = false\ndoh = \"https://x/#y\"\nrewind = \"0\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Interval != 10*time.Second || c.Theme != "light" || c.Cards != "filled" || *c.Mouse || c.Tab != "path" || *c.Path || c.DoH != "https://x/#y" || *c.Rewind != 0 || !c.ShouldRemember() {
		t.Errorf("%+v", c)
	}
	for _, bad := range []string{"x = 1", "theme", "theme = dark", "cards = \"round\"", "tab = \"nowhere\"", "interval = \"1s\"", "interval = \"soon\"", "rewind = \"-1s\"", "mouse = yes", "mouse = true\nmouse = false"} {
		if _, err := Parse(strings.NewReader(bad)); err == nil || !strings.Contains(err.Error(), "line") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// Every setting in the template works once uncommented.
func TestTemplate(t *testing.T) {
	var b strings.Builder
	n := 0
	for l := range strings.Lines(Template) {
		if k, _, ok := strings.Cut(strings.TrimPrefix(l, "# "), " = "); ok && !strings.Contains(k, " ") {
			b.WriteString(strings.TrimPrefix(l, "# "))
			n++
		}
	}
	if _, err := Parse(strings.NewReader(b.String())); err != nil || n != 9 {
		t.Errorf("%d settings, %v", n, err)
	}
}

func TestFiles(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_STATE_HOME", dir)
	if _, ok := LoadState(StatePath()); ok {
		t.Error("a state out of nothing")
	}
	if err := SaveState(StatePath(), State{Tab: "path"}); err != nil {
		t.Fatal(err)
	}
	if s, ok := LoadState(StatePath()); !ok || s.Tab != "path" {
		t.Errorf("%+v", s)
	}
	p := filepath.Join(dir, "a", "config.toml")
	if err := WriteTemplate(p); err != nil {
		t.Fatal(err)
	}
	if err := WriteTemplate(p); !os.IsExist(err) {
		t.Errorf("overwrote: %v", err)
	}
	if _, err := Load(p); err != nil {
		t.Error(err)
	}
	if _, err := Load(filepath.Join(dir, "none")); err != nil {
		t.Error(err)
	}
}
