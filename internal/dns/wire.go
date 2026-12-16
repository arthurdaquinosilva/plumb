// Package dns speaks the Domain Name System: it writes queries and reads
// answers in the wire format of RFC 1035, and walks the delegations from
// the root to the servers that hold a name.
package dns

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// Record types (RFC 1035, 3596, 9460).
const (
	TypeA     uint16 = 1
	TypeNS    uint16 = 2
	TypeCNAME uint16 = 5
	TypeSOA   uint16 = 6
	TypeMX    uint16 = 15
	TypeTXT   uint16 = 16
	TypeAAAA  uint16 = 28
	TypeOPT   uint16 = 41
	TypeHTTPS uint16 = 65
)

var typeNames = map[uint16]string{
	TypeA: "A", TypeNS: "NS", TypeCNAME: "CNAME", TypeSOA: "SOA", TypeMX: "MX", TypeTXT: "TXT",
	TypeAAAA: "AAAA", TypeOPT: "OPT", TypeHTTPS: "HTTPS", 12: "PTR", 33: "SRV", 39: "DNAME", 43: "DS", 46: "RRSIG", 47: "NSEC", 50: "NSEC3", 257: "CAA",
}

// TypeName is a record type as dig prints it: "AAAA", or "TYPE99".
func TypeName(t uint16) string {
	if s, ok := typeNames[t]; ok {
		return s
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// Response codes.
const (
	NoError  = 0
	FormErr  = 1
	ServFail = 2
	NXDomain = 3
	NotImp   = 4
	Refused  = 5
)

var rcodeNames = []string{"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED"}

// RcodeName is a response code as dig prints it.
func RcodeName(c int) string {
	if c >= 0 && c < len(rcodeNames) {
		return rcodeNames[c]
	}
	return "RCODE" + strconv.Itoa(c)
}

// Record is one resource record.
type Record struct {
	Name  string     `json:"name"` // lower case, without the final dot; "." is the root
	Type  uint16     `json:"type"`
	TTL   uint32     `json:"ttl"` // seconds
	Value string     `json:"value"`
	Addr  netip.Addr `json:"addr,omitzero"`  // of A and AAAA
	ALPN  []string   `json:"alpn,omitempty"` // of HTTPS
}

// Question is what a message asks.
type Question struct {
	Name string
	Type uint16
}

// Message is a DNS message.
type Message struct {
	ID            uint16
	Response      bool
	Authoritative bool // AA: from a server that holds the zone
	Truncated     bool // TC: ask again over TCP
	RecursionDes  bool // RD: "find it for me"
	RecursionAv   bool // RA: the server offers to
	Rcode         int
	Questions     []Question
	Answer        []Record
	Authority     []Record
	Additional    []Record
}

// Limits on what is read: no honest answer comes near them.
const (
	maxRecords  = 512
	maxPointers = 32
	classIN     = 1
	// udpSize is the answer size plumb accepts over UDP: 1232 bytes fit
	// the smallest IPv6 MTU (1280) without fragments.
	udpSize = 1232
)

var (
	errShort = errors.New("the DNS message is cut short")
	errName  = errors.New("the DNS message holds an invalid name")
)

// Query writes a question. recurse asks the server to find the answer
// (RD), as resolvers do; the walk from the root asks without.
func Query(id uint16, name string, typ uint16, recurse bool) ([]byte, error) {
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b, id)
	if recurse {
		b[2] = 1 // RD
	}
	b[5] = 1  // one question
	b[11] = 1 // one additional record: EDNS
	b, err := appendName(b, name)
	if err != nil {
		return nil, err
	}
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, classIN)
	// EDNS (RFC 6891): a record of type OPT whose class is the answer
	// size accepted over UDP; without it the limit is 512 bytes.
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, TypeOPT)
	b = binary.BigEndian.AppendUint16(b, udpSize)
	b = append(b, 0, 0, 0, 0) // extended rcode, version, flags
	b = append(b, 0, 0)       // no options
	return b, nil
}

// appendName writes a name as labels: 7 example 3 com 0.
func appendName(b []byte, name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return append(b, 0), nil
	}
	if len(name) > 253 {
		return nil, errName
	}
	for l := range strings.SplitSeq(name, ".") {
		if l == "" || len(l) > 63 {
			return nil, errName
		}
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0), nil
}

// Parse reads a message. It never trusts a length or a pointer in it.
func Parse(b []byte) (*Message, error) {
	if len(b) < 12 {
		return nil, errShort
	}
	m := &Message{
		ID:            binary.BigEndian.Uint16(b),
		Response:      b[2]&0x80 != 0,
		Authoritative: b[2]&0x04 != 0,
		Truncated:     b[2]&0x02 != 0,
		RecursionDes:  b[2]&0x01 != 0,
		RecursionAv:   b[3]&0x80 != 0,
		Rcode:         int(b[3] & 0x0f),
	}
	off := 12
	for range binary.BigEndian.Uint16(b[4:]) {
		name, n, err := readName(b, off)
		if err != nil {
			return nil, err
		}
		if n+4 > len(b) {
			return nil, errShort
		}
		m.Questions = append(m.Questions, Question{name, binary.BigEndian.Uint16(b[n:])})
		if off = n + 4; len(m.Questions) > 4 {
			return nil, errors.New("the DNS message holds too many questions")
		}
	}
	total := 0
	for i, to := range []*[]Record{&m.Answer, &m.Authority, &m.Additional} {
		for range binary.BigEndian.Uint16(b[6+2*i:]) {
			if total++; total > maxRecords {
				return nil, errors.New("the DNS message holds too many records")
			}
			r, class, n, err := readRecord(b, off)
			if err != nil {
				if m.Truncated {
					return m, nil // what fitted is whole; TCP brings the rest
				}
				return nil, err
			}
			off = n
			if r.Type == TypeOPT { // EDNS: its TTL holds the rcode's upper bits
				m.Rcode |= int(r.TTL>>24) << 4
				continue
			}
			if class == classIN {
				*to = append(*to, r)
			}
		}
	}
	return m, nil
}

// readName reads the name at off and returns where what follows starts.
// A name may end in a pointer to an earlier one (compression): each must
// point further back than the last, so they cannot loop.
func readName(b []byte, off int) (string, int, error) {
	var sb strings.Builder
	end, limit := -1, off
	for hops := 0; ; {
		if off >= len(b) {
			return "", 0, errShort
		}
		n := int(b[off])
		switch n & 0xc0 {
		case 0x00:
			off++
			if n == 0 {
				if end < 0 {
					end = off
				}
				if sb.Len() == 0 {
					return ".", end, nil
				}
				return sb.String(), end, nil
			}
			if off+n > len(b) {
				return "", 0, errShort
			}
			if sb.Len()+n+1 > 254 {
				return "", 0, errName
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			for _, c := range b[off : off+n] {
				switch {
				case c >= 'A' && c <= 'Z':
					sb.WriteByte(c + 'a' - 'A')
				case c == '.' || c == '\\' || c <= ' ' || c >= 0x7f: // as dig shows them: \046
					fmt.Fprintf(&sb, `\%03d`, c)
				default:
					sb.WriteByte(c)
				}
			}
			off += n
		case 0xc0:
			if off+1 >= len(b) {
				return "", 0, errShort
			}
			to := (n&0x3f)<<8 | int(b[off+1])
			if end < 0 {
				end = off + 2
			}
			if hops++; to >= limit || hops > maxPointers {
				return "", 0, errName
			}
			off, limit = to, to
		default:
			return "", 0, errName
		}
	}
}

func readRecord(b []byte, off int) (r Record, class uint16, next int, err error) {
	if r.Name, off, err = readName(b, off); err != nil {
		return r, 0, 0, err
	}
	if off+10 > len(b) {
		return r, 0, 0, errShort
	}
	r.Type = binary.BigEndian.Uint16(b[off:])
	class = binary.BigEndian.Uint16(b[off+2:])
	r.TTL = binary.BigEndian.Uint32(b[off+4:])
	n := int(binary.BigEndian.Uint16(b[off+8:]))
	off += 10
	if off+n > len(b) {
		return r, 0, 0, errShort
	}
	next = off + n
	data := b[off:next]
	bad := fmt.Errorf("the DNS message holds an invalid %s record", TypeName(r.Type))
	// name reads a name inside the record, which may point outside of it
	// but not run past it.
	name := func(at int) (string, int, error) {
		s, e, err := readName(b, at)
		if err == nil && e > next {
			err = bad
		}
		return s, e, err
	}
	switch r.Type {
	case TypeA:
		if n != 4 {
			return r, 0, 0, bad
		}
		r.Addr, _ = netip.AddrFromSlice(data)
		r.Value = r.Addr.String()
	case TypeAAAA:
		if n != 16 {
			return r, 0, 0, bad
		}
		r.Addr, _ = netip.AddrFromSlice(data)
		r.Value = r.Addr.String()
	case TypeNS, TypeCNAME, 12, 39:
		if r.Value, _, err = name(off); err != nil {
			return r, 0, 0, err
		}
	case TypeMX:
		if n < 3 {
			return r, 0, 0, bad
		}
		host, _, err := name(off + 2)
		if err != nil {
			return r, 0, 0, err
		}
		r.Value = fmt.Sprintf("%d %s", binary.BigEndian.Uint16(data), host)
	case TypeSOA:
		mname, e, err := name(off)
		if err != nil {
			return r, 0, 0, err
		}
		rname, e, err := name(e)
		if err != nil {
			return r, 0, 0, err
		}
		if e+20 > next {
			return r, 0, 0, bad
		}
		// The last field is how long a negative answer may be kept.
		r.Value = fmt.Sprintf("%s %s %d, negative TTL %d", mname, rname, binary.BigEndian.Uint32(b[e:]), binary.BigEndian.Uint32(b[e+16:]))
	case TypeTXT:
		var sb strings.Builder
		for i := 0; i < len(data); {
			l := int(data[i])
			if i++; i+l > len(data) {
				return r, 0, 0, bad
			}
			sb.Write(data[i : i+l])
			i += l
		}
		r.Value = strconv.Quote(sb.String())
	case TypeHTTPS:
		if n < 3 {
			return r, 0, 0, bad
		}
		host, e, err := name(off + 2)
		if err != nil {
			return r, 0, 0, err
		}
		r.Value = fmt.Sprintf("%d %s", binary.BigEndian.Uint16(data), host)
		for e+4 <= next { // parameters: a key, a length, a value
			key, l := binary.BigEndian.Uint16(b[e:]), int(binary.BigEndian.Uint16(b[e+2:]))
			if e += 4; e+l > next {
				return r, 0, 0, bad
			}
			if key == 1 { // alpn: names after their lengths
				for v := b[e : e+l]; len(v) > 0 && int(v[0]) < len(v); v = v[1+int(v[0]):] {
					r.ALPN = append(r.ALPN, string(v[1:1+int(v[0])]))
				}
				r.Value += " alpn=" + strings.Join(r.ALPN, ",")
			}
			e += l
		}
	default:
		r.Value = fmt.Sprintf("%d bytes", n)
	}
	return r, class, next, nil
}

// Final follows the CNAMEs for name within the answer, and returns where
// they end and the records of type typ there.
func (m *Message) Final(name string, typ uint16) (string, []Record) {
	name = canonical(name)
	for range 16 {
		var found []Record
		next := ""
		for _, r := range m.Answer {
			if !strings.EqualFold(r.Name, name) {
				continue
			}
			if r.Type == typ {
				found = append(found, r)
			} else if r.Type == TypeCNAME {
				next = r.Value
			}
		}
		if len(found) > 0 || next == "" {
			return name, found
		}
		name = next
	}
	return name, nil
}

func canonical(name string) string {
	if name = strings.ToLower(strings.TrimSuffix(name, ".")); name == "" {
		return "."
	}
	return name
}

// within reports whether name is zone or below it.
func within(name, zone string) bool {
	return zone == "." || name == zone || strings.HasSuffix(name, "."+zone)
}
