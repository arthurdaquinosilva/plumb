// Package record saves the reports of a session, and plays them back.
//
// A recording is a gzip-compressed stream of JSON lines: a header, then a
// report for each moment:
//
//	{"format":"plumb-recording","version":1,"plumb":"v1.0.0","started":"…","target":"https://shop.example"}
//	{"target":{…},"time":"…","check":1,"local":{…}}
//	{"target":{…},"time":"…","check":1,"local":{…},"dns":{…}}
//
// Reports are stored as measured, not as judged: a newer plumb may explain
// an old recording better. Each is written out at once, so a recording cut
// short plays back up to its last whole line.
//
// A recording holds this machine's addresses and the routers near it, which
// say where it is. It never holds logins, cookies or queries of URLs: the
// probes do not keep them.
package record

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/clean"
	"github.com/arthurdaquinosilva/plumb/internal/probe"
	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// Format identifies plumb's recordings; Version changes when older readers
// could misread newer files.
const (
	Format  = "plumb-recording"
	Version = 1
)

// Limits on what Open reads: a small file can unpack to a huge one.
const (
	maxLine    = 4 << 20
	maxReports = 20000
	maxTotal   = 1 << 30
)

// Header is a recording's first line.
type Header struct {
	Format  string    `json:"format"`
	Version int       `json:"version"`
	Plumb   string    `json:"plumb"`
	Started time.Time `json:"started"`
	Target  string    `json:"target"`
}

// Writer records reports.
type Writer struct {
	mu  sync.Mutex
	f   io.WriteCloser
	z   *gzip.Writer
	e   *json.Encoder
	err error
}

// Create starts a recording in a new file, readable by its owner only. It
// refuses to overwrite.
func Create(path string, h Header) (*Writer, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	w, err := NewWriter(f, h)
	if err != nil {
		f.Close()
	}
	return w, err
}

// NewWriter starts a recording on f.
func NewWriter(f io.WriteCloser, h Header) (*Writer, error) {
	h.Format, h.Version = Format, Version
	z := gzip.NewWriter(f)
	w := &Writer{f: f, z: z, e: json.NewEncoder(z)}
	w.put(h)
	return w, w.err
}

func (w *Writer) put(v any) {
	if w.err == nil {
		w.err = w.e.Encode(v)
	}
	if w.err == nil {
		w.err = w.z.Flush()
	}
}

// Add records r.
func (w *Writer) Add(r report.Report) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.put(r)
}

// Close ends the recording, and returns the first error there was.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return errors.Join(w.err, w.z.Close(), w.f.Close())
}

// Recording is a whole session, read from a file.
type Recording struct {
	Header  Header
	Reports []report.Report
	Cut     bool // it ends in the middle of a line
}

// Open reads a recording.
func Open(path string) (*Recording, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	r, err := Read(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return r, nil
}

// Read reads a recording. Anyone may have written it: its text is cleaned.
func Read(f io.Reader) (*Recording, error) {
	z, err := gzip.NewReader(f)
	if err != nil {
		return nil, errors.New("not a plumb recording")
	}
	sc := bufio.NewScanner(io.LimitReader(z, maxTotal))
	sc.Buffer(make([]byte, 64<<10), maxLine)
	var out Recording
	if !sc.Scan() || json.Unmarshal(sc.Bytes(), &out.Header) != nil || out.Header.Format != Format {
		return nil, errors.New("not a plumb recording")
	}
	if out.Header.Version > Version {
		return nil, fmt.Errorf("it was made by a newer plumb (%s): update to play it", clean.Limited(out.Header.Plumb, 40))
	}
	clean.All(&out.Header)
	for sc.Scan() && len(out.Reports) < maxReports {
		var r report.Report
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			out.Cut = true
			break
		}
		if n := len(out.Reports); n > 0 && r.Time.Before(out.Reports[n-1].Time) {
			r.Time = out.Reports[n-1].Time // time only goes forward
		}
		clean.All(&r)
		out.Reports = append(out.Reports, r)
	}
	if sc.Err() != nil {
		out.Cut = true
	}
	if len(out.Reports) == 0 {
		return nil, errors.New("the recording holds no measurements")
	}
	return &out, nil
}

// Player is a Source that plays a recording.
type Player struct {
	*Recording
	mu     sync.Mutex
	speed  float64
	paused bool
	ended  bool
	wake   chan struct{}
}

// NewPlayer plays r, speed recorded seconds for each second.
func NewPlayer(r *Recording, speed float64) *Player {
	return &Player{Recording: r, speed: speed, wake: make(chan struct{}, 1)}
}

// Speed is how many recorded seconds pass in one.
func (p *Player) Speed() float64 { p.mu.Lock(); defer p.mu.Unlock(); return p.speed }

// Ended reports whether the last report was played.
func (p *Player) Ended() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.ended }

// Paused reports whether the player waits.
func (p *Player) Paused() bool { p.mu.Lock(); defer p.mu.Unlock(); return p.paused }

// SetSpeed changes the speed, within reason.
func (p *Player) SetSpeed(x float64) {
	p.mu.Lock()
	p.speed = min(max(x, 0.25), 64)
	p.mu.Unlock()
	p.nudge()
}

// Pause stops the player, or lets it go on.
func (p *Player) Pause(on bool) {
	p.mu.Lock()
	p.paused = on
	p.mu.Unlock()
	p.nudge()
}

func (p *Player) nudge() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Watch implements probe.Source. The target is the recording's.
func (p *Player) Watch(ctx context.Context, _ target.Target, _ <-chan struct{}, emit func(report.Report)) {
	const step = 100 * time.Millisecond
	at := p.Reports[0].Time // the recorded moment shown
	for i := 0; i < len(p.Reports); {
		if !p.Reports[i].Time.After(at) {
			emit(p.Reports[i])
			i++
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		case <-time.After(step):
			p.mu.Lock()
			if !p.paused {
				at = at.Add(time.Duration(float64(step) * p.speed))
			}
			p.mu.Unlock()
		}
	}
	p.mu.Lock()
	p.ended = true
	p.mu.Unlock()
	emit(p.Reports[len(p.Reports)-1]) // to show that it ended
}

// Once implements probe.Source: how the recording ends.
func (p *Player) Once(context.Context, target.Target) report.Report {
	return p.Reports[len(p.Reports)-1]
}

// Load implements probe.Source.
func (p *Player) Load(_ context.Context, _ target.Target, emit func(report.Load)) {
	emit(report.Load{Err: "a recording cannot be measured again"})
}

// Recorder is a Source that records what another one reports.
type Recorder struct {
	probe.Source
	W *Writer
}

// Watch implements probe.Source.
func (r Recorder) Watch(ctx context.Context, t target.Target, again <-chan struct{}, emit func(report.Report)) {
	r.Source.Watch(ctx, t, again, func(x report.Report) {
		r.W.Add(x)
		emit(x)
	})
}

var _ probe.Source = (*Player)(nil)

// Name suggests a file name for a recording of t made at now.
func Name(t target.Target, now time.Time) string {
	host := strings.Map(func(r rune) rune {
		if r == '.' || r == '-' || r >= '0' && r <= '9' || r >= 'a' && r <= 'z' {
			return r
		}
		return '-'
	}, t.Host)
	return host + "-" + now.Format("20060102-150405") + ".plumb"
}
