package dns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"
)

// Timeout is how long one server has to answer one question.
const Timeout = 2 * time.Second

// Reply is a server's answer and how it came.
type Reply struct {
	*Message
	Time time.Duration
	TCP  bool // the answer did not fit in UDP
}

// Exchange asks server one question over UDP, and again over TCP when the
// answer does not fit.
func Exchange(ctx context.Context, server netip.AddrPort, name string, typ uint16, recurse bool) (Reply, error) {
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	id := uint16(rand.Uint32())
	q, err := Query(id, name, typ, recurse)
	if err != nil {
		return Reply{}, err
	}
	start := time.Now()
	m, err := exchangeUDP(ctx, server, q, id, name, typ)
	if err != nil {
		return Reply{}, err
	}
	if !m.Truncated {
		return Reply{Message: m, Time: time.Since(start)}, nil
	}
	whole, err := exchangeTCP(ctx, server, q)
	if err == nil {
		err = check(whole, id, name, typ)
	}
	if err != nil {
		return Reply{}, fmt.Errorf("the answer does not fit in UDP, and over TCP: %w", err)
	}
	return Reply{Message: whole, Time: time.Since(start), TCP: true}, nil
}

func exchangeUDP(ctx context.Context, server netip.AddrPort, q []byte, id uint16, name string, typ uint16) (*Message, error) {
	var d net.Dialer // connected: the kernel drops what others send
	c, err := d.DialContext(ctx, "udp", server.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })()
	if _, err := c.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, err
		}
		m, err := Parse(buf[:n])
		if err != nil && n >= 2 && binary.BigEndian.Uint16(buf) == id {
			return nil, err
		}
		if err != nil || check(m, id, name, typ) != nil {
			continue // not ours: late, or forged
		}
		return m, nil
	}
}

func exchangeTCP(ctx context.Context, server netip.AddrPort, q []byte) (*Message, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", server.String())
	if err != nil {
		return nil, err
	}
	defer c.Close()
	defer context.AfterFunc(ctx, func() { c.SetDeadline(time.Unix(1, 0)) })()
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)); err != nil {
		return nil, err
	}
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, err
	}
	b := make([]byte, binary.BigEndian.Uint16(size[:]))
	if _, err := io.ReadFull(c, b); err != nil {
		return nil, err
	}
	return Parse(b)
}

// check reports whether m answers what was asked.
func check(m *Message, id uint16, name string, typ uint16) error {
	if !m.Response || m.ID != id {
		return errors.New("the answer is to another question")
	}
	if len(m.Questions) == 0 && m.Rcode != NoError {
		return nil // some servers refuse without repeating the question
	}
	if len(m.Questions) != 1 || m.Questions[0].Type != typ || !strings.EqualFold(m.Questions[0].Name, canonical(name)) {
		return errors.New("the answer is to another question")
	}
	return nil
}

// ExchangeHTTPS asks a DNS over HTTPS server (RFC 8484), such as
// https://dns.example/dns-query.
func ExchangeHTTPS(ctx context.Context, url, name string, typ uint16) (Reply, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*Timeout)
	defer cancel()
	q, err := Query(0, name, typ, true) // 0, so that caches can keep answers
	if err != nil {
		return Reply{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(q))
	if err != nil {
		return Reply{}, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	start := time.Now()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return Reply{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Reply{}, fmt.Errorf("the DNS over HTTPS server answered %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 65536))
	if err != nil {
		return Reply{}, err
	}
	m, err := Parse(b)
	if err == nil {
		err = check(m, 0, name, typ)
	}
	return Reply{Message: m, Time: time.Since(start)}, err
}
