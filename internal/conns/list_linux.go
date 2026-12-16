package conns

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Partial says what List leaves out.
const Partial = "programs' names: yours only, others' need root"

// List reads /proc/net, which has every socket, and /proc/PID/fd, which
// says whose they are, for the user's own programs.
func List(ctx context.Context) ([]Socket, error) {
	owners := map[string]int{} // by the socket's inode
	fds, _ := filepath.Glob("/proc/[0-9]*/fd/*")
	for _, fd := range fds {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if to, err := os.Readlink(fd); err == nil && strings.HasPrefix(to, "socket:[") {
			pid, _ := strconv.Atoi(strings.Split(fd, "/")[2])
			owners[strings.Trim(to[7:], "[]")] = pid
		}
	}
	var all []Socket
	var first error
	for _, f := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := os.ReadFile("/proc/net/" + f)
		if err != nil {
			if first == nil && f == "tcp" {
				first = err
			}
			continue
		}
		for _, p := range parseProc(strings.TrimSuffix(f, "6"), string(b)) {
			if p.sock.PID = owners[p.inode]; p.sock.PID != 0 {
				name, _ := os.ReadFile("/proc/" + strconv.Itoa(p.sock.PID) + "/comm")
				p.sock.Name = strings.TrimSpace(string(name))
			}
			all = append(all, p.sock)
		}
	}
	return arrange(all), first
}
