package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/config"
	"github.com/arthurdaquinosilva/plumb/internal/probe"
)

func isolate(t *testing.T) (cfg, state string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("XDG_STATE_HOME", dir)
	t.Setenv("NO_COLOR", "")
	return config.Path(), config.StatePath()
}

func TestParseArgs(t *testing.T) {
	for _, c := range []struct {
		args []string
		ok   bool
		want func(options) bool
	}{
		{[]string{}, true, func(o options) bool { return o.address == "" && o.interval == probe.DefaultInterval }},
		{[]string{"--interval", "10s", "example.com"}, true, func(o options) bool { return o.address == "example.com" && o.interval == 10*time.Second }},
		{[]string{"why", "--json", "x.example"}, true, func(o options) bool { return o.why && o.json && o.address == "x.example" }},
		{[]string{"record", "--duration", "1m", "x.example", "f.plumb"}, true, func(o options) bool { return o.headless && o.record == "f.plumb" }},
		{[]string{"replay", "--speed", "4", "f.plumb"}, true, func(o options) bool { return o.replay == "f.plumb" && o.speed == 4 }},
		{[]string{"a", "b"}, false, nil},
		{[]string{"why"}, false, nil},
		{[]string{"record", "x.example"}, false, nil},
		{[]string{"--interval", "1s"}, false, nil},
		{[]string{"--tab", "nowhere"}, false, nil},
		{[]string{"--demo", "--record", "f"}, false, nil},
		{[]string{"--doh", "http://insecure/"}, false, nil},
		{[]string{"replay", "--speed", "0", "f"}, false, nil},
		{[]string{"doctor", "extra"}, false, nil},
	} {
		var stderr bytes.Buffer
		o, err := parseArgs(c.args, &stderr)
		if (err == nil) != c.ok || c.ok && !c.want(o) {
			t.Errorf("%v: %v %q %+v", c.args, err, stderr.String(), o)
		}
	}
}

func TestWhyDemo(t *testing.T) {
	isolate(t)
	for _, d := range probe.DemoTargets {
		var out, errs bytes.Buffer
		code := run([]string{"why", "--demo", d.Address}, &out, &errs)
		if code == 2 || out.Len() == 0 {
			t.Errorf("%s: exit %d %q", d.Address, code, errs.String())
		}
	}
	var out, errs bytes.Buffer
	if code := run([]string{"why", "--demo", "expired.example"}, &out, &errs); code != whyWrong || !strings.Contains(out.String(), "expired") {
		t.Errorf("exit %d: %s", code, out.String())
	}
	out.Reset()
	if code := run([]string{"why", "--demo", "--json", "shop.example"}, &out, &errs); code != whyFine {
		t.Errorf("exit %d", code)
	}
	var v struct {
		Status   string
		Measured struct{ Target struct{ Host string } }
	}
	if err := json.Unmarshal(out.Bytes(), &v); err != nil || v.Status != "fine" || v.Measured.Target.Host != "shop.example" {
		t.Errorf("%v %+v", err, v)
	}
	if code := run([]string{"why", "http://[::1"}, &out, &errs); code != whyNoIdea {
		t.Errorf("a bad address: exit %d", code)
	}
}

func TestRunExitStatus(t *testing.T) {
	isolate(t)
	for _, c := range []struct {
		args []string
		code int
		out  string
	}{
		{[]string{"--version"}, 0, "plumb dev"},
		{[]string{"--help"}, 0, ""},
		{[]string{"--nonsense"}, 2, ""},
		{[]string{"completion"}, 2, ""},
		{[]string{"completion", "zsh"}, 0, "overview path names machine learn"},
		{[]string{"completion", "bash"}, 0, "shop.example"},
		{[]string{"config"}, 0, "not created yet"},
		{[]string{"doctor"}, 0, "Nothing was sent"},
		{[]string{"replay", "/nonexistent.plumb"}, 1, ""},
		{[]string{"why", "-4", "::1"}, 2, ""},                // an IPv6 address under -4
		{[]string{"why", "-6", "127.0.0.1"}, 2, ""},          // and the other way round
		{[]string{"why", "-4", "-6", "shop.example"}, 2, ""}, // nothing left to use
		{[]string{"record", "-4", "::1", "/dev/null"}, 2, ""},
	} {
		var out, errs bytes.Buffer
		if code := run(c.args, &out, &errs); code != c.code || !strings.Contains(out.String(), c.out) {
			t.Errorf("%v: exit %d, %q %q", c.args, code, out.String(), errs.String())
		}
	}
}

// Every flag in every --help is in the man page and all three completions.
func TestEveryFlagIsDocumented(t *testing.T) {
	man, err := os.ReadFile("../../docs/plumb.1")
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"--help"}, {"why", "--help"}, {"record", "--help"}, {"replay", "--help"}, {"doctor", "--help"}, {"config", "--help"}} {
		var stdout, stderr bytes.Buffer
		run(args, &stdout, &stderr)
		for _, line := range strings.Split(stderr.String(), "\n") {
			f := strings.Fields(line)
			if len(f) == 0 || !strings.HasPrefix(f[0], "-") {
				continue
			}
			name := strings.TrimLeft(f[0], "-")
			// -4 and -6 are written with one dash, as other programs do.
			dashes, fishOpt := "--", "-l "
			if len(name) == 1 {
				dashes, fishOpt = "-", "-o "
			}
			if !strings.Contains(string(man), strings.Repeat(`\-`, len(dashes))+strings.ReplaceAll(name, "-", `\-`)) {
				t.Errorf("%v: --%s is not in docs/plumb.1", args, name)
			}
			for sh, script := range map[string]string{"bash": bashCompletion, "zsh": zshCompletion, "fish": fishCompletion} {
				want := dashes + name
				if sh == "fish" {
					want = fishOpt + name
				}
				if !strings.Contains(script, want) {
					t.Errorf("%v: --%s is not in the %s completion", args, name, sh)
				}
			}
		}
	}
}

func TestSettingsAndSession(t *testing.T) {
	cfg, state := isolate(t)
	os.MkdirAll(filepath.Dir(cfg), 0o700)
	os.WriteFile(cfg, []byte("interval = \"12s\"\npath = false\ntab = \"names\"\ndoh = \"https://d/q\"\n"), 0o600)
	var errs bytes.Buffer
	o, err := parseArgs([]string{"--tab", "path"}, &errs)
	if err != nil {
		t.Fatal(err)
	}
	if err := o.settle(); err != nil {
		t.Fatal(err)
	}
	if o.interval != 12*time.Second || !o.noPath || o.doh != "https://d/q" || o.session().Tab != "path" {
		t.Errorf("%+v", o)
	}
	config.SaveState(state, config.State{Tab: "machine"})
	o, _ = parseArgs(nil, &errs)
	o.settle()
	if o.session().Tab != "names" { // the settings file wins over the remembered view
		t.Errorf("tab %q", o.session().Tab)
	}
	os.WriteFile(cfg, []byte("bad"), 0o600)
	if code := run([]string{"why", "--demo", "shop.example"}, &bytes.Buffer{}, &errs); code != 2 {
		t.Errorf("a broken settings file: exit %d", code)
	}
}

func TestCrashReport(t *testing.T) {
	isolate(t)
	p := writeCrash("boom", []byte("stack"))
	b, err := os.ReadFile(p)
	if err != nil || !strings.Contains(string(b), "panic: boom") {
		t.Errorf("%v %q", err, b)
	}
}
