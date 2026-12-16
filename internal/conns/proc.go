package conns

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
)

// procSocket is a line of /proc/net/tcp and the like.
type procSocket struct {
	sock  Socket
	inode string
}

// The states of include/net/tcp_states.h, in hexadecimal in the file.
var procStates = map[string]string{"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT_1", "05": "FIN_WAIT_2",
	"06": "TIME_WAIT", "07": "CLOSED", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING"}

// parseProc reads /proc/net/tcp, tcp6, udp or udp6 (proc(5)).
func parseProc(proto, s string) (out []procSocket) {
	first := true
	for l := range strings.Lines(s) {
		f := strings.Fields(l)
		if first || len(f) < 10 {
			first = false
			continue
		}
		local, ok := procAddr(f[1])
		remote, ok2 := procAddr(f[2])
		if !ok || !ok2 {
			continue
		}
		p := procSocket{Socket{Proto: proto, Local: local}, f[9]}
		if remote.Port() != 0 {
			p.sock.Remote = remote
		}
		if proto == "tcp" {
			p.sock.State = procStates[f[3]]
		}
		out = append(out, p)
	}
	return out
}

// procAddr reads "0100007F:0050": 32-bit words in the machine's byte order.
func procAddr(s string) (netip.AddrPort, bool) {
	h, p, _ := strings.Cut(s, ":")
	port, err := strconv.ParseUint(p, 16, 16)
	b, err2 := hex.DecodeString(h)
	if err != nil || err2 != nil || len(b)%4 != 0 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		binary.NativeEndian.PutUint32(b[i:], binary.BigEndian.Uint32(b[i:]))
	}
	a, ok := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(a.Unmap(), uint16(port)), ok
}
