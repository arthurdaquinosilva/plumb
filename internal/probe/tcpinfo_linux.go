package probe

import (
	"net"
	"time"

	"golang.org/x/sys/unix"

	"github.com/arthurdaquinosilva/plumb/internal/report"
)

// tcpInfo reads the kernel's view of c (TCP_INFO, tcp(7)), whose times are
// in microseconds and whose window is in segments.
func tcpInfo(c net.Conn) *report.TCPInfo {
	var out *report.TCPInfo
	onFD(c, func(fd int) {
		i, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		if err != nil {
			return
		}
		out = &report.TCPInfo{
			RTT: time.Duration(i.Rtt) * time.Microsecond, RTTVar: time.Duration(i.Rttvar) * time.Microsecond,
			MSS: int(i.Snd_mss), Cwnd: int(i.Snd_cwnd * i.Snd_mss), Retrans: int(i.Total_retrans),
		}
	})
	return out
}
