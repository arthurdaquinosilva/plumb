package probe

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// Limits of a load test.
const (
	LoadTime     = 10 * time.Second
	LoadBytes    = 100 << 20
	loadStreams  = 4
	loadRequests = 40 // in all: a small page is not asked for endlessly
)

// Load implements Source: it times connections to the target, first while
// the line is quiet, and then while it downloads the target's page.
func (l *Live) Load(ctx context.Context, t target.Target, emit func(report.Load)) {
	var out report.Load
	fail := func(why string) { out.Running, out.Err = false, why; emit(out) }
	if !t.HTTP() {
		fail("only an http or https address can be downloaded from")
		return
	}
	d := l.lookupName(ctx, t)
	if len(d.Addrs) == 0 {
		fail("the name has no address")
		return
	}
	addrs, _ := pick(d.Addrs)
	tcp := l.connectAll(ctx, addrs, t.Port)
	if tcp.Chosen < 0 {
		fail("the target does not accept connections")
		return
	}
	to := tcp.Attempts[tcp.Chosen].Addr
	sample := func() time.Duration {
		if a := l.connect(ctx, to); a.Outcome == report.Connected {
			return a.Time
		}
		return -1
	}
	var idle []time.Duration
	out.Running = true
	for range 5 {
		idle = append(idle, sample())
		out.Idle = median(idle)
		emit(out)
		if !pause(ctx, 150*time.Millisecond) {
			return
		}
	}

	dctx, cancel := context.WithTimeout(ctx, LoadTime)
	defer cancel()
	var bytes, requests, worked atomic.Int64
	var mu sync.Mutex
	var why string
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{Timeout: connectTimeout}).DialContext(ctx, "tcp", to.String())
			},
			TLSClientConfig:    &tls.Config{RootCAs: l.roots, NextProtos: []string{"http/1.1"}}, // a connection for each stream
			DisableCompression: true, MaxResponseHeaderBytes: 64 << 10,
		},
	}
	defer client.CloseIdleConnections()
	start := time.Now()
	var streams sync.WaitGroup
	for range loadStreams {
		streams.Go(func() {
			buf := make([]byte, 64<<10)
			for dctx.Err() == nil && bytes.Load() < LoadBytes && requests.Add(1) <= loadRequests {
				req, err := http.NewRequestWithContext(dctx, http.MethodGet, t.URL(), nil)
				if err != nil {
					return
				}
				req.Header.Set("User-Agent", l.UserAgent)
				resp, err := client.Do(req)
				if err != nil {
					if dctx.Err() == nil {
						mu.Lock()
						why = cause(err)
						mu.Unlock()
					}
					return
				}
				if resp.StatusCode != http.StatusOK {
					mu.Lock()
					why = "the server answered " + resp.Status + ": give the address of a file it serves"
					mu.Unlock()
					resp.Body.Close()
					return
				}
				worked.Add(1)
				for bytes.Load() < LoadBytes {
					n, err := resp.Body.Read(buf)
					bytes.Add(int64(n))
					if err == io.EOF {
						break
					}
					if err != nil {
						resp.Body.Close()
						return
					}
				}
				resp.Body.Close()
				if !pause(dctx, 50*time.Millisecond) {
					return
				}
			}
		})
	}
	finished := make(chan struct{})
	go func() { streams.Wait(); close(finished) }()
	pause(ctx, 300*time.Millisecond) // let the download get going
sampling:
	for {
		select {
		case <-finished:
			break sampling
		default:
		}
		out.Samples = append(slices.Clip(out.Samples), sample())
		out.Loaded, out.Bytes, out.Took = median(out.Samples), bytes.Load(), time.Since(start)
		emit(out)
		if !pause(ctx, 200*time.Millisecond) {
			break
		}
	}
	cancel()
	<-finished
	out.Bytes, out.Running = bytes.Load(), false
	if out.Took == 0 {
		out.Took = time.Since(start)
	}
	if worked.Load() == 0 {
		out.Err = why
		if out.Err == "" {
			out.Err = "nothing was downloaded"
		}
	}
	emit(out)
}

// pause waits for d, and reports false when ctx ended first.
func pause(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

// median of the samples that are not negative.
func median(d []time.Duration) time.Duration {
	d = slices.DeleteFunc(slices.Clone(d), func(x time.Duration) bool { return x < 0 })
	if len(d) == 0 {
		return 0
	}
	slices.Sort(d)
	return d[len(d)/2]
}

var _ Source = (*Live)(nil)
