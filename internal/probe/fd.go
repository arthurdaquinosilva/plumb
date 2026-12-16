package probe

import (
	"net"
	"syscall"
)

// onFD calls f with c's file descriptor.
func onFD(c net.Conn, f func(fd int)) {
	if sc, ok := c.(syscall.Conn); ok {
		if rc, err := sc.SyscallConn(); err == nil {
			rc.Control(func(fd uintptr) { f(int(fd)) })
		}
	}
}
