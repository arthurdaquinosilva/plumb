package conns

import (
	"net/netip"
	"strconv"
	"strings"
)

// parseLsof reads what lsof -F prints: a line for each fact, whose first
// letter says which. A file's facts follow those of its process.
//
//	p612
//	cpostgres
//	f7
//	PTCP
//	n127.0.0.1:5432
//	TST=LISTEN
func parseLsof(out string) []Socket {
	var all []Socket
	var pid int
	var name string
	var cur *Socket
	done := func() {
		if cur != nil && cur.Local.IsValid() && (cur.Local.Port() != 0 || cur.Remote.IsValid()) {
			all = append(all, *cur)
		}
		cur = nil
	}
	for l := range strings.Lines(out) {
		l = strings.TrimRight(l, "\n")
		if l == "" {
			continue
		}
		v := l[1:]
		switch l[0] {
		case 'p':
			done()
			pid, _ = strconv.Atoi(v)
			name = ""
		case 'c':
			name = unescape(v)
		case 'f':
			done()
			cur = &Socket{PID: pid, Name: name}
		case 'P':
			if cur != nil {
				cur.Proto = strings.ToLower(v)
			}
		case 'n':
			if cur != nil {
				local, remote, _ := strings.Cut(v, "->")
				cur.Local, cur.Remote = endpoint(local), endpoint(remote)
			}
		case 'T':
			if s, ok := strings.CutPrefix(v, "ST="); ok && cur != nil {
				if s == "CLOSED" {
					cur = nil // a socket that was never used
					continue
				}
				cur.State = s
			}
		}
	}
	done()
	return all
}

// endpoint reads "*:80", "127.0.0.1:80" or "[::1]:80".
func endpoint(s string) netip.AddrPort {
	if p, ok := strings.CutPrefix(s, "*:"); ok {
		if p == "*" {
			return netip.AddrPort{}
		}
		s = "0.0.0.0:" + p
	}
	a, err := netip.ParseAddrPort(s)
	if err != nil {
		return netip.AddrPort{}
	}
	return a
}

// unescape undoes lsof's \x20 for a space in a program's name.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && s[i+1] == 'x' {
			if n, err := strconv.ParseUint(s[i+2:i+4], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
