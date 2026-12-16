package clean

import (
	"strings"
	"testing"
	"unicode"

	"github.com/charmbracelet/x/ansi"
)

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                "example.com",
		"\x1b[2J\x1b[Hgotcha":        "gotcha",
		"\x1b]0;evil title\x07name":  "name",
		"\x1b]8;;http://x\x1b\\link": "link",
		"a\tb\nc":                    "a    b ⏎ c",
		"\u202egnp.exe":              "gnp.exe",
		"pay\u200bpal":               "paypal",
		"\u009b31mred":               "red",
		"bad\xffbyte":                "bad�byte",
		"日本語":                        "日本語",
	} {
		if got := Text(in); got != want {
			t.Errorf("Text(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAll(t *testing.T) {
	type inner struct{ S string }
	v := struct {
		A string
		B []string
		C *inner
		D []inner
		E []byte
		f string
	}{"\x1b[31ma", []string{"b\x07"}, &inner{"c\r"}, []inner{{"d\x00"}, {strings.Repeat("é", MaxText)}}, []byte("\x1b"), "\x1b"}
	All(&v)
	if v.A != "a" || v.B[0] != "b" || v.C.S != "c" || v.D[0].S != "d" {
		t.Errorf("not clean: %+v", v)
	}
	if n := len(v.D[1].S); n > MaxText+len("…") {
		t.Errorf("a long string kept %d bytes", n)
	}
	_ = v.f
}

func FuzzText(f *testing.F) {
	for _, s := range []string{"web", "\x1b[2J\x1b[Hgotcha", "a\tb\nc", "\x1b]0;title\x07x", "\u202eevil", "\x9b31m", "\x1bX\x1b\\"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		out := Text(s)
		for _, r := range out {
			if unicode.IsControl(r) {
				t.Fatalf("Text(%q) = %q keeps %U", s, out, r)
			}
		}
		if ansi.Strip(out) != out {
			t.Fatalf("Text(%q) = %q keeps an escape sequence", s, out)
		}
	})
}
