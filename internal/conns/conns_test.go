package conns

import (
	"context"
	"net"
	"net/netip"
	"os"
	"testing"
)

func TestParseLsof(t *testing.T) {
	got := parseLsof("p612\ncpostgres\nf7\nPTCP\nn127.0.0.1:5432\nTST=LISTEN\nTQR=0\nf8\nPTCP\nn[::1]:5432->[::1]:50000\nTST=ESTABLISHED\n" +
		"p9\ncMy\\x20App\nf3\nPUDP\nn*:5353\nf4\nPUDP\nn*:*\nf5\nPTCP\nn*:99\nTST=CLOSED\n")
	if len(got) != 3 {
		t.Fatalf("%+v", got)
	}
	if s := got[0]; s.Name != "postgres" || s.PID != 612 || !s.Listening() || s.Reach() != Machine {
		t.Errorf("%+v", s)
	}
	if s := got[1]; s.State != "ESTABLISHED" || s.Remote.String() != "[::1]:50000" || s.Reach() != Nobody {
		t.Errorf("%+v", s)
	}
	if s := got[2]; s.Name != "My App" || s.Reach() != Everyone || s.Local.Port() != 5353 {
		t.Errorf("%+v", s)
	}
}

// The file's words are in the byte order of the machine that wrote it: all
// those plumb is built for are little-endian.
func TestParseProc(t *testing.T) {
	got := parseProc("tcp", "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"+
		"   0: 0100007F:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 12345 1\n"+
		"   1: 1701A8C0:CB92 2871CB00:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 777 1\n"+
		"   2: garbage\n")
	if len(got) != 2 || got[0].sock.Local.String() != "127.0.0.1:5432" || got[0].sock.State != "LISTEN" || got[0].sock.Remote.IsValid() || got[0].inode != "12345" {
		t.Fatalf("%+v", got)
	}
	if s := got[1].sock; s.Local.String() != "192.168.1.23:52114" || s.Remote.String() != "0.203.113.40:443" {
		t.Errorf("%+v", s)
	}
	six := parseProc("tcp", "x\n 0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 0 0 0 0 0 5 1\n")
	if len(six) != 1 || six[0].sock.Local.String() != "[::1]:80" {
		t.Errorf("%+v", six)
	}
}

func TestArrangeMerges(t *testing.T) {
	d := Demo()
	if d[0].Local.Port() != 22 || d[0].Count != 2 || !d[0].Listening() {
		t.Errorf("%+v", d[0])
	}
	for i := 1; i < len(d); i++ {
		if rank(d[i]) < rank(d[i-1]) {
			t.Errorf("out of order at %d: %+v", i, d[i])
		}
	}
}

// This test's own sockets are in the list.
func TestListFindsOurs(t *testing.T) {
	if _, err := os.Stat("/proc/net/tcp"); err != nil {
		if _, err := os.Stat("/usr/sbin/lsof"); err != nil {
			t.Skip("neither /proc nor lsof")
		}
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	all, err := List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := netip.MustParseAddrPort(l.Addr().String())
	for _, s := range all {
		if s.Local == want && s.Listening() {
			if s.PID != os.Getpid() || s.Name == "" {
				t.Errorf("%+v", s)
			}
			return
		}
	}
	t.Errorf("%v is not in the list of %d", want, len(all))
}

func FuzzParse(f *testing.F) {
	f.Add("p1\ncx\nf1\nPTCP\nn*:1\nTST=LISTEN\n")
	f.Add("x\n 0: 0100007F:1538 00000000:0000 0A 0 0 0 0 0 5 1\n")
	f.Fuzz(func(t *testing.T, s string) {
		parseLsof(s)
		parseProc("tcp", s)
	})
}
