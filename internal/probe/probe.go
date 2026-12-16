// Package probe measures the way to a target, layer by layer. It reads and
// never judges: package explain says what the numbers mean.
//
// Source is where reports come from: Live measures, Demo makes them up, and
// package record plays them back.
package probe

import (
	"context"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/report"
	"github.com/arthurdaquinosilva/plumb/internal/target"
)

// Source gives reports about a target.
type Source interface {
	// Watch measures until ctx ends, and calls emit, never twice at once,
	// with a new report whenever something is known. A check of every
	// layer repeats at each interval, or when again receives.
	Watch(ctx context.Context, t target.Target, again <-chan struct{}, emit func(report.Report))
	// Once measures every layer once and returns what it found.
	Once(ctx context.Context, t target.Target) report.Report
	// Load measures how much a download slows other connections down. It
	// moves a lot of data, so it runs only when the user asks.
	Load(ctx context.Context, t target.Target, emit func(report.Load))
}

// Limits on every operation. Nothing waits longer, whatever the network
// does.
const (
	lookupTimeout    = 8 * time.Second // the system resolver retries by itself
	walkTimeout      = 12 * time.Second
	connectTimeout   = 5 * time.Second
	handshakeTimeout = 6 * time.Second
	requestTimeout   = 12 * time.Second
	probeTimeout     = 1500 * time.Millisecond

	maxHops      = 30
	maxRedirects = 5
	maxPerFamily = 2          // addresses tried of IPv4, and of IPv6
	maxBody      = 256 * 1024 // of a page, read to time it
	onceRounds   = 5          // of the path, for Once

	// walkEvery is the time between walks from the root: its servers are
	// everyone's, and their answers are good for days.
	walkEvery = 10 * time.Minute

	// RoundEvery is the time between two probes of the same hop.
	RoundEvery = 2 * time.Second
	// DefaultInterval is the time between checks, and MinInterval the
	// least: each is a few dozen packets and one page.
	DefaultInterval = 30 * time.Second
	MinInterval     = 5 * time.Second
)
