package conns

import (
	"context"
	"errors"
	"os/exec"
)

// Partial says what List leaves out.
const Partial = "your programs only: others' need root"

// List asks lsof, which is part of macOS. Without root it knows about the
// user's own programs.
func List(ctx context.Context) ([]Socket, error) {
	cmd := exec.CommandContext(ctx, "/usr/sbin/lsof", "-nP", "-iTCP", "-iUDP", "-FpcfPnT")
	out, err := cmd.Output()
	var exit *exec.ExitError
	if err != nil && !(errors.As(err, &exit) && ctx.Err() == nil) { // 1 is "some could not be read", or none
		return nil, err
	}
	return arrange(parseLsof(string(out))), nil
}
