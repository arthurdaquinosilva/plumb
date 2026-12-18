// Command plumb follows a connection to an address through every layer,
// and explains what it finds.
package main

import (
	_ "github.com/arthurdaquinosilva/tuikit/termsetup" // first: see its doc

	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/muesli/termenv"

	"github.com/arthurdaquinosilva/plumb/internal/clean"
	"github.com/arthurdaquinosilva/plumb/internal/config"
	"github.com/arthurdaquinosilva/plumb/internal/conns"
	"github.com/arthurdaquinosilva/plumb/internal/probe"
	"github.com/arthurdaquinosilva/plumb/internal/record"
	"github.com/arthurdaquinosilva/plumb/internal/target"
	"github.com/arthurdaquinosilva/plumb/internal/ui"
	"github.com/arthurdaquinosilva/tuikit/style"
)

var version = "dev"

const usageText = `plumb: follow a connection to an address through every layer, and say what is wrong

usage:
  plumb [flags] [ADDRESS]          watch every layer of the way to ADDRESS
  plumb why [flags] ADDRESS        the same verdict without the UI; exits 0, 1 or 2
  plumb doctor                     what plumb can measure on this machine, sending nothing
  plumb record [flags] ADDRESS FILE  record the measurements, without the UI
  plumb replay [flags] FILE        play a recording back in the UI
  plumb config [--init]            show where settings live, or create the file
  plumb completion SHELL           print a completion script: bash, zsh or fish

ADDRESS is a name, an IP, host:port or a URL: example.com, 1.1.1.1,
db.example.com:5432, http://example.com/page, tls://mail.example.com:993.

flags:
`

// options are what the command line asks for, and then, where it says
// nothing, the settings file.
type options struct {
	address  string
	demo     bool
	interval time.Duration
	theme    string
	cards    string
	tab      string
	rewind   time.Duration
	record   string
	noPath   bool
	four     bool // -4
	six      bool // -6
	doh      string
	debug    string
	noMouse  bool
	noState  bool
	version  bool

	why      bool
	json     bool
	busy     bool
	doctor   bool
	headless bool          // plumb record
	duration time.Duration // plumb record: stop after this long
	replay   string
	speed    float64

	config     string
	settings   bool
	init       bool
	completion string

	given map[string]bool
	file  config.Config
}

const (
	defaultRewind = 30 * time.Minute
	configUsage   = "settings `file`"
	rewindUsage   = "keep this much of the recent past, for [ and ] (`duration`; 0 = off)"
	intervalUsage = "time between checks of every layer, at least 5s (the path is probed every 2s)"
	cardsUsage    = "card `style`: bordered, or filled (a background instead of a border)"
	dohUsage      = "also ask this DNS over HTTPS server (`URL`), to compare its answer with your resolver's"
)

var errUsage = errors.New("usage")

// measuring adds the flags of everything that probes.
func measuring(fs *flag.FlagSet, c *options) {
	fs.DurationVar(&c.interval, "interval", probe.DefaultInterval, intervalUsage)
	fs.BoolVar(&c.noPath, "no-path", false, "send no traceroute or path MTU probes")
	fs.BoolVar(&c.four, "4", false, "use only IPv4 addresses: for the path, the connections and the request")
	fs.BoolVar(&c.six, "6", false, "use only IPv6 addresses: for the path, the connections and the request")
	fs.StringVar(&c.doh, "doh", "", dohUsage)
	fs.StringVar(&c.debug, "debug", "", "log every step and how long it took to `file`")
	fs.StringVar(&c.config, "config", config.Path(), configUsage)
}

// only is 4 or 6 under -4 or -6, and 0 otherwise.
func (c options) only() int {
	switch {
	case c.four:
		return 4
	case c.six:
		return 6
	}
	return 0
}

// parseTarget is the address asked for, of the kind -4 or -6 asks for.
func (c options) parseTarget() (target.Target, error) {
	t, err := target.Parse(c.address)
	if err != nil {
		return t, err
	}
	if c.four && c.six {
		return t, errors.New("-4 and -6 together leave no address to use")
	}
	if n := c.only(); n != 0 && t.IP.IsValid() && t.IP.Is4() != (n == 4) {
		return t, fmt.Errorf("%s is an IPv%d address, and -%d asks for IPv%d only", t.IP, 10-n, n, n)
	}
	return t, nil
}

func parseArgs(args []string, stderr io.Writer) (options, error) {
	c := options{speed: 1}
	sub := ""
	if len(args) > 0 && slices.Contains([]string{"why", "doctor", "record", "replay", "config", "completion"}, args[0]) {
		sub, args = args[0], args[1:]
	}
	if sub == "completion" {
		c.completion = strings.Join(args, " ")
		if c.completion == "" {
			c.completion = "?"
		}
		return c, nil
	}
	name := strings.TrimSpace("plumb " + sub)
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	usage := func(head string) {
		fs.Usage = func() {
			fmt.Fprint(stderr, head)
			fs.PrintDefaults()
		}
	}
	operands := 1
	switch sub {
	case "config":
		fs.StringVar(&c.config, "config", config.Path(), configUsage)
		fs.BoolVar(&c.init, "init", false, "create the settings file, with every setting explained")
		c.settings, operands = true, 0
	case "doctor":
		fs.StringVar(&c.config, "config", config.Path(), configUsage)
		c.doctor, operands = true, 0
	case "why":
		usage("usage: plumb why [flags] ADDRESS\n\nchecks every layer once and says what is wrong, without the UI\nexits 0 when it works, 1 when something is broken, 2 when plumb cannot tell\n\nflags:\n")
		measuring(fs, &c)
		fs.BoolVar(&c.demo, "demo", false, "ask about a made-up target (plumb why --demo shop.example)")
		fs.BoolVar(&c.json, "json", false, "print the measurements and the verdict as JSON")
		fs.BoolVar(&c.busy, "busy", false, "also measure the delay while downloading from the target (bufferbloat): up to 10 s and 100 MiB")
		c.why = true
	case "record":
		usage("usage: plumb record [flags] ADDRESS FILE\n\nrecords the measurements of ADDRESS until ctrl+c, for plumb replay\n\nflags:\n")
		measuring(fs, &c)
		fs.DurationVar(&c.duration, "duration", 0, "stop after this long, e.g. 10m (default: until interrupted)")
		c.headless, operands = true, 2
	case "replay":
		usage("usage: plumb replay [flags] FILE\n\nplays a recording back in the UI: space pauses, + and - change the speed\n\nflags:\n")
		fs.Float64Var(&c.speed, "speed", 1, "recorded seconds per second")
		fs.StringVar(&c.theme, "theme", "", "colour `theme`: "+strings.Join(style.Names(), ", "))
		fs.StringVar(&c.cards, "cards", "", cardsUsage)
		fs.DurationVar(&c.rewind, "rewind", defaultRewind, rewindUsage)
		fs.BoolVar(&c.noMouse, "no-mouse", false, "leave the mouse to the terminal")
		fs.StringVar(&c.config, "config", config.Path(), configUsage)
	default:
		usage(usageText)
		measuring(fs, &c)
		fs.BoolVar(&c.demo, "demo", false, "follow made-up targets, healthy and broken, instead of real ones")
		fs.StringVar(&c.theme, "theme", "", "colour `theme`: "+strings.Join(style.Names(), ", ")+" (default dark; mono under NO_COLOR)")
		fs.StringVar(&c.cards, "cards", "", cardsUsage)
		fs.StringVar(&c.tab, "tab", "", "`view` at startup: "+strings.Join(config.Tabs, ", "))
		fs.DurationVar(&c.rewind, "rewind", defaultRewind, rewindUsage)
		fs.StringVar(&c.record, "record", "", "also record the measurements to `file`, for plumb replay")
		fs.BoolVar(&c.noMouse, "no-mouse", false, "leave the mouse to the terminal")
		fs.BoolVar(&c.noState, "no-state", false, "neither restore nor save the view")
		fs.BoolVar(&c.version, "version", false, "print the version and exit")
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return c, err
		}
		return c, errUsage
	}
	c.given = map[string]bool{}
	fs.Visit(func(f *flag.Flag) { c.given[f.Name] = true })
	rest := fs.Args()
	fail := func(f string, a ...any) (options, error) {
		fmt.Fprintf(stderr, "plumb: "+f+"\n", a...)
		return c, errUsage
	}
	switch {
	case sub == "" && len(rest) > 1:
		return fail("one ADDRESS, after the flags (see plumb --help)")
	case sub == "why" && len(rest) != 1:
		return fail("plumb why needs one ADDRESS, after the flags (see plumb why --help)")
	case sub == "replay" && len(rest) != 1:
		return fail("plumb replay needs one FILE (see plumb replay --help)")
	case sub == "record" && len(rest) != 2:
		return fail("plumb record needs an ADDRESS and a FILE (see plumb record --help)")
	case operands == 0 && len(rest) > 0:
		return fail("unexpected argument %q", rest[0])
	case c.interval != 0 && c.interval < probe.MinInterval:
		return fail("--interval must be at least %s", probe.MinInterval)
	case c.rewind < 0:
		return fail("--rewind must not be negative")
	case sub == "replay" && (c.speed <= 0 || c.speed > 64):
		return fail("--speed must be above 0 and at most 64")
	case c.tab != "" && !slices.Contains(config.Tabs, c.tab):
		return fail("--tab %q is not one of %s", c.tab, strings.Join(config.Tabs, ", "))
	case c.demo && c.record != "":
		return fail("--record records real measurements, not --demo")
	case c.doh != "" && !strings.HasPrefix(c.doh, "https://"):
		return fail("--doh needs an https:// URL")
	}
	switch sub {
	case "replay":
		c.replay = rest[0]
	case "record":
		c.address, c.record = rest[0], rest[1]
	default:
		if len(rest) > 0 {
			c.address = rest[0]
		}
	}
	return c, nil
}

// settle fills in from the settings file what the command line left out.
func (c *options) settle() error {
	if c.given["config"] {
		if _, err := os.Stat(c.config); err != nil {
			return err
		}
	}
	f, err := config.Load(c.config)
	if err != nil {
		return err
	}
	c.file = f
	if f.Interval > 0 && !c.given["interval"] {
		c.interval = f.Interval
	}
	if f.Rewind != nil && !c.given["rewind"] {
		c.rewind = *f.Rewind
	}
	if !c.given["theme"] && os.Getenv("NO_COLOR") == "" {
		c.theme = f.Theme
	}
	if !c.given["cards"] {
		c.cards = f.Cards
	}
	if f.Mouse != nil && !*f.Mouse {
		c.noMouse = true
	}
	if f.Path != nil && !*f.Path && !c.given["no-path"] {
		c.noPath = true
	}
	if f.DoH != "" && !c.given["doh"] {
		c.doh = f.DoH
	}
	return nil
}

func (c *options) remembers() bool {
	return !c.noState && c.file.ShouldRemember() && !c.demo && c.replay == ""
}

func (c *options) session() config.State {
	var st config.State
	if c.remembers() {
		st, _ = config.LoadState(config.StatePath())
	}
	if c.file.Tab != "" {
		st.Tab = c.file.Tab
	}
	if c.tab != "" {
		st.Tab = c.tab
	}
	return st
}

// live is the source that measures, set up as the options say.
func (c *options) live(stderr io.Writer) (*probe.Live, func(), error) {
	l := &probe.Live{Interval: c.interval, NoPath: c.noPath, Only: c.only(), DoH: c.doh, UserAgent: "plumb/" + version}
	if c.debug == "" {
		return l, func() {}, nil
	}
	f, err := os.OpenFile(c.debug, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, err
	}
	lg := log.New(f, "", log.LstdFlags|log.Lmicroseconds)
	l.Trace = func(what string, took time.Duration, detail string) {
		lg.Printf("%-10s %9v  %s", what, took.Round(time.Microsecond), detail)
	}
	return l, func() { f.Close() }, nil
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	c, err := parseArgs(args, stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return 0
	case err != nil:
		return 2
	case c.version:
		fmt.Fprintln(stdout, "plumb", version)
		return 0
	case c.completion != "":
		return runCompletion(c.completion, stdout, stderr)
	case c.settings:
		return runConfig(c, stdout, stderr)
	case c.doctor:
		return doctor(stdout)
	}
	if err := c.settle(); err != nil {
		fmt.Fprintln(stderr, "plumb:", err)
		return 2
	}
	switch {
	case c.why:
		return runWhy(c, stdout, stderr)
	case c.headless:
		return runRecord(c, stderr)
	}
	if err := style.SetCards(c.cards); err != nil {
		fmt.Fprintln(stderr, "plumb:", err)
		return 2
	}
	if err := style.Configure(c.theme); err != nil {
		fmt.Fprintln(stderr, "plumb:", err)
		return 2
	}
	opts := ui.Options{Version: version, Interval: c.interval, Rewind: c.rewind, Session: c.session(),
		Sockets: conns.List, Partial: conns.Partial, Copy: func(s string) { termenv.DefaultOutput().Copy(s) }}
	if opts.Interval == 0 {
		opts.Interval = probe.DefaultInterval
	}
	if c.address != "" {
		t, err := c.parseTarget()
		if err != nil {
			fmt.Fprintln(stderr, "plumb:", clean.Text(err.Error()))
			return 2
		}
		opts.Target = t
	}
	switch {
	case c.replay != "":
		rec, err := record.Open(c.replay)
		if err != nil {
			fmt.Fprintln(stderr, "plumb:", err)
			return 1
		}
		if rec.Cut {
			fmt.Fprintln(stderr, "plumb: the recording was cut short; it plays up to its last whole measurement")
		}
		p := record.NewPlayer(rec, c.speed)
		opts.Source, opts.Replay, opts.Sockets = p, p, nil
	case c.demo:
		opts.Source, opts.Demo = &probe.Demo{}, true
		opts.Sockets = nil
		opts.Partial = "made up, like the targets"
		if opts.Target.Host == "" {
			opts.Target, _ = target.Parse(probe.DemoTargets[0].Address)
		}
	default:
		l, done, err := c.live(stderr)
		if err != nil {
			fmt.Fprintln(stderr, "plumb:", err)
			return 2
		}
		defer done()
		opts.Source = l
		if c.record != "" {
			if opts.Target.Host == "" {
				fmt.Fprintln(stderr, "plumb: --record needs an ADDRESS")
				return 2
			}
			w, err := record.Create(c.record, record.Header{Plumb: version, Started: time.Now(), Target: opts.Target.String()})
			if err != nil {
				fmt.Fprintln(stderr, "plumb:", err)
				return 2
			}
			defer w.Close()
			opts.Source = record.Recorder{Source: l, W: w}
		}
	}
	if c.demo {
		opts.Sockets = demoSockets
	}
	progOpts := []tea.ProgramOption{tea.WithAltScreen()}
	if !c.noMouse {
		progOpts = append(progOpts, tea.WithMouseCellMotion())
	}
	var crash string
	m := ui.New(opts)
	defer m.Close()
	prog := tea.NewProgram(guarded{m, &crash}, progOpts...)
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP, syscall.SIGTERM)
	defer signal.Stop(hup)
	go func() {
		<-hup
		prog.Quit()
	}()
	last, err := prog.Run()
	if err != nil {
		fmt.Fprintln(stderr, "plumb:", err)
		if crash != "" {
			fmt.Fprintf(stderr, "plumb crashed. What led to it is in %s: please attach it to a bug report, after a look at what it says.\n", crash)
		}
		return 1
	}
	if g, ok := last.(guarded); ok {
		g.Close()
		if c.remembers() {
			if err := config.SaveState(config.StatePath(), g.Session()); err != nil {
				fmt.Fprintln(stderr, "plumb: the view was not saved:", err)
			}
		}
	}
	return 0
}
