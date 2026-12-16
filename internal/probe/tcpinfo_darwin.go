package probe

import (
	"net"
	"time"

	"golang.org/x/sys/unix"

	"github.com/arthurdaquinosilva/plumb/internal/report"
)

// tcpInfo reads the kernel's view of c (TCP_CONNECTION_INFO in tcp.h),
// whose times are in milliseconds.
func tcpInfo(c net.Conn) *report.TCPInfo {
	var out *report.TCPInfo
	onFD(c, func(fd int) {
		i, err := unix.GetsockoptTCPConnectionInfo(fd, unix.IPPROTO_TCP, unix.TCP_CONNECTION_INFO)
		if err != nil {
			return
		}
		out = &report.TCPInfo{
			RTT: time.Duration(i.Srtt) * time.Millisecond, RTTVar: time.Duration(i.Rttvar) * time.Millisecond,
			MSS: int(i.Maxseg), Cwnd: int(i.Snd_cwnd), Retrans: int(i.Txretransmitpackets),
		}
	})
	return out
}
