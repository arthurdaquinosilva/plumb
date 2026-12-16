package main

import (
	"context"

	"github.com/arthurdaquinosilva/plumb/internal/conns"
)

func demoSockets(context.Context) ([]conns.Socket, error) { return conns.Demo(), nil }
