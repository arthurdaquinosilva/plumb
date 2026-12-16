package record

import (
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/probe"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

type buffer struct{ bytes.Buffer }

func (*buffer) Close() error { return nil }

func record(t testing.TB, reports ...report.Report) []byte {
	t.Helper()
	var b buffer
	w, err := NewWriter(&b, Header{Plumb: "test", Target: "x"})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range reports {
		w.Add(r)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func demos(t testing.TB) (out []report.Report) {
	at := time.Date(2026, 12, 11, 15, 0, 0, 0, time.UTC)
	for i, d := range probe.DemoTargets {
		tg, err := target.Parse(d.Address)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, (&probe.Demo{Now: func() time.Time { return at.Add(time.Duration(i) * time.Second) }}).Report(tg, 1, 5))
	}
	return out
}

// Every field of every demo target survives the way to a file and back.
func TestRoundTrip(t *testing.T) {
	want := demos(t)
	got, err := Read(bytes.NewReader(record(t, want...)))
	if err != nil || got.Cut || len(got.Reports) != len(want) {
		t.Fatalf("%v, %d reports", err, len(got.Reports))
	}
	for i := range want {
		if !reflect.DeepEqual(got.Reports[i], want[i]) {
			t.Errorf("%s changed:\n got %+v\nwant %+v", want[i].Target.Host, got.Reports[i], want[i])
		}
	}
}

func TestCutShort(t *testing.T) {
	b := record(t, demos(t)...)
	got, err := Read(bytes.NewReader(b[:len(b)*2/3]))
	if err != nil || len(got.Reports) == 0 || !got.Cut {
		t.Fatalf("%v", err)
	}
}

func TestNotARecording(t *testing.T) {
	pack := func(s string) []byte {
		var b bytes.Buffer
		z := gzip.NewWriter(&b)
		z.Write([]byte(s))
		z.Close()
		return b.Bytes()
	}
	for in, want := range map[string]string{
		"hello":                 "not a plumb",
		string(pack("hello\n")): "not a plumb",
		string(pack(`{"format":"plumb-recording","version":1}` + "\n")):                         "no measurements",
		string(pack(`{"format":"plumb-recording","version":99,"plumb":"v9\u001b[31m"}` + "\n")): "newer plumb (v9)",
	} {
		if _, err := Read(strings.NewReader(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v, want %q", err, want)
		}
	}
}

func TestCreateRefusesToOverwrite(t *testing.T) {
	p := filepath.Join(t.TempDir(), "a.plumb")
	w, err := Create(p, Header{})
	if err != nil {
		t.Fatal(err)
	}
	w.Close()
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if _, err := Create(p, Header{}); !os.IsExist(err) {
		t.Errorf("%v", err)
	}
}

func TestPlayer(t *testing.T) {
	rec, err := Read(bytes.NewReader(record(t, demos(t)...)))
	if err != nil {
		t.Fatal(err)
	}
	p := NewPlayer(rec, 64)
	var got []string
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	p.Watch(ctx, target.Target{}, nil, func(r report.Report) { got = append(got, r.Target.Host) })
	if len(got) != len(rec.Reports)+1 || !p.Ended() {
		t.Errorf("played %d of %d", len(got), len(rec.Reports))
	}
}

func FuzzRead(f *testing.F) {
	f.Add(record(f, demos(f)[:2]...))
	f.Add([]byte{0x1f, 0x8b})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Read(bytes.NewReader(b))
		if err == nil && len(r.Reports) == 0 {
			t.Fatal("an empty recording was accepted")
		}
	})
}
