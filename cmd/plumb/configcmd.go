package main

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/arthurdaquinosilva/plumb/internal/config"
)

// runConfig is plumb config: where the settings and the session are, or
// with --init, a settings file to edit. It returns the exit status.
func runConfig(c options, stdout, stderr io.Writer) int {
	if c.init {
		err := config.WriteTemplate(c.config)
		switch {
		case errors.Is(err, os.ErrExist):
			fmt.Fprintf(stderr, "plumb: %s already exists; edit it, or remove it first\n", c.config)
			return 1
		case err != nil:
			fmt.Fprintln(stderr, "plumb:", err)
			return 1
		}
		fmt.Fprintf(stdout, "wrote %s\n", c.config)
		return 0
	}
	cfg, err := config.Load(c.config)
	status := "not created yet (plumb config --init writes one)"
	if _, serr := os.Stat(c.config); serr == nil {
		status = "ok"
	}
	if err != nil {
		status = "invalid: " + err.Error()
	}
	fmt.Fprintf(stdout, "settings  %s\n          %s\n", c.config, status)
	state := "nothing remembered yet"
	if st, ok := config.LoadState(config.StatePath()); ok {
		state = "view " + or(st.Tab, config.Tabs[0])
	}
	if !cfg.ShouldRemember() {
		state = "disabled (remember = false)"
	}
	fmt.Fprintf(stdout, "session   %s\n          %s\n", config.StatePath(), state)
	return 0
}

func or(s, def string) string {
	if s == "" {
		return def
	}
	return s
}
