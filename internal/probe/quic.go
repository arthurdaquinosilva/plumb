package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/arthurdaquinosilva/plumb/internal/report"
)

// quic asks whether HTTP/3's transport gets through, when the server says
// it offers it. It returns nil when nothing announces HTTP/3.
func (l *Live) quic(ctx context.Context, to netip.AddrPort, e report.Exchange, d *report.DNS) *report.QUIC {
	q := &report.QUIC{}
	if strings.Contains(e.Get("Alt-Svc"), "h3") {
		q.Advertised = "the Alt-Svc header"
	} else if d != nil {
		for _, a := range d.Answers {
			for _, r := range a.Records {
				if slices.Contains(r.ALPN, "h3") {
					q.Advertised = "the DNS HTTPS record"
				}
			}
		}
	}
	if q.Advertised == "" {
		return nil
	}
	start := time.Now()
	for range 2 { // UDP loses packets
		v, took, err := askVersions(ctx, to)
		if err == nil {
			q.Answered, q.Versions, q.Time, q.Err = true, v, took, ""
			break
		}
		q.Err = cause(err)
	}
	l.trace("quic "+to.String(), start, q.Err)
	return q
}

// askVersions sends a QUIC packet with a version no one speaks. A server
// must answer with the versions it does speak (RFC 9000 §6): proof that
// UDP gets there and back and that QUIC listens, without a connection.
func askVersions(ctx context.Context, to netip.AddrPort) ([]string, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "udp", to.String())
	if err != nil {
		return nil, 0, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })()
	ids := make([]byte, 16)
	rand.Read(ids)
	p := make([]byte, 0, 1200)
	p = append(p, 0xc0)                              // long header
	p = binary.BigEndian.AppendUint32(p, 0x1a2a3a4a) // reserved for exactly this
	p = append(append(p, 8), ids[:8]...)             // destination connection ID
	p = append(append(p, 8), ids[8:]...)             // source connection ID
	p = p[:1200]                                     // servers ignore smaller first packets
	start := time.Now()
	if _, err := c.Write(p); err != nil {
		return nil, 0, err
	}
	buf := make([]byte, 2048)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, 0, err
		}
		if v, ok := parseVersions(buf[:n], ids); ok {
			return v, time.Since(start), nil
		}
	}
}

// parseVersions reads a Version Negotiation packet, which repeats our IDs
// the other way round.
func parseVersions(b, ids []byte) (out []string, ok bool) {
	want := append(append([]byte{8}, ids[8:]...), append([]byte{8}, ids[:8]...)...)
	if len(b) < 5+len(want) || b[0]&0x80 == 0 || binary.BigEndian.Uint32(b[1:]) != 0 || !bytes.Equal(b[5:5+len(want)], want) {
		return nil, false
	}
	for b = b[5+len(want):]; len(b) >= 4 && len(out) < 16; b = b[4:] {
		switch v := binary.BigEndian.Uint32(b); {
		case v == 1:
			out = append(out, "v1")
		case v == 0x6b3343cf:
			out = append(out, "v2")
		case v&0x0f0f0f0f == 0x0a0a0a0a: // made up, to keep others honest
		case v>>8 == 0xff0000:
			out = append(out, fmt.Sprintf("draft-%d", v&0xff))
		default:
			out = append(out, fmt.Sprintf("0x%08x", v))
		}
	}
	return out, true
}
