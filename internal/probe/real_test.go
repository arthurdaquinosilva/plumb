package probe

import (
	"context"
	"encoding/json"
	"os"
	"testing"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// TestReal measures one real address, by hand:
// PLUMB_LIVE=example.com go test ./internal/probe -run Real -v
func TestReal(t *testing.T) {
	name := os.Getenv("PLUMB_LIVE")
	if name == "" {
		t.Skip("set PLUMB_LIVE=address to measure it")
	}
	tg, err := target.Parse(name)
	if err != nil {
		t.Fatal(err)
	}
	l := &Live{UserAgent: "plumb/test", Trace: func(w string, d time.Duration, s string) { t.Logf("%-50s %v %s", w, d, s) }}
	r := l.Once(context.Background(), tg)
	for i := range r.Path.Hops {
		r.Path.Hops[i].Past = nil
	}
	r.DNS.Walk = nil
	b, _ := json.MarshalIndent(r, "", " ")
	t.Logf("%s", b)
}
