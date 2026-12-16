package target

import (
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for in, want := range map[string]string{
		"example.com":                         "https://example.com",
		"Example.COM.":                        "https://example.com",
		"example.com/a?token=x":               "https://example.com/a?…",
		"example.com:80":                      "http://example.com",
		"example.com:8080":                    "http://example.com:8080",
		"example.com:8443":                    "https://example.com:8443",
		"example.com:993":                     "tls://example.com:993",
		"db.example:5432":                     "db.example:5432",
		"tcp://db.example:5432":               "db.example:5432",
		"https://me:secret@example.com/x":     "https://example.com/x",
		"me:secret@example.com":               "https://example.com",
		"http://example.com/a?b=c#d":          "http://example.com/a?…",
		"1.1.1.1":                             "https://1.1.1.1",
		"2606:4700:4700::1111":                "https://[2606:4700:4700::1111]",
		"[2606:4700:4700::1111]:53":           "[2606:4700:4700::1111]:53",
		"https://[2606:4700:4700::1111]:8443": "https://[2606:4700:4700::1111]:8443",
		"bücher.example":                      "https://xn--bcher-kva.example",
		"my_host.example":                     "https://my_host.example",
		"fe80::1%en0":                         "https://[fe80::1%25en0]",
		"[fe80::1%en0]:22":                    "[fe80::1%en0]:22",
		"localhost:3000":                      "http://localhost:3000",
	} {
		got, err := Parse(in)
		if err != nil || got.String() != want {
			t.Errorf("Parse(%q) = %q, %v; want %q", in, got, err, want)
		}
		if strings.Contains(in, "secret") && !got.DroppedLogin {
			t.Errorf("Parse(%q) does not say the login was dropped", in)
		}
	}
	for _, in := range []string{"", "  ", "ftp://x", "a b", "x:0", "x:99999", "tcp://x", "a..b", "\x1b[31m", "http://", strings.Repeat("a", 64) + ".com"} {
		if got, err := Parse(in); err == nil {
			t.Errorf("Parse(%q) = %+v, want an error", in, got)
		}
	}
}

func TestErrorsHideLogins(t *testing.T) {
	for _, in := range []string{"https://me:hunter2@exa mple.com/", "https://me:hunter2@[::1/", "https://me:hunter2%zz@x/", "me:hunter2@a b"} {
		if _, err := Parse(in); err == nil || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("Parse(%q): %v", in, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	for _, s := range []string{"example.com", "https://a:b@c:1/d?e", "[::1]:80", "bücher.example", "a@b@c", "x/%zz"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := Parse(s)
		if err != nil {
			return
		}
		if got.Host == "" || got.Port == 0 {
			t.Fatalf("Parse(%q) = %+v", s, got)
		}
		if len(got.String()) > 4096 {
			return // escaping made it longer than Parse accepts
		}
		again, err := Parse(got.String())
		if err != nil || again.Host != got.Host || again.Port != got.Port {
			t.Fatalf("Parse(%q) = %q, which reads back as %+v, %v", s, got, again, err)
		}
	})
}
