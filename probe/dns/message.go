// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

const MaxMessage = 65535
const MaxRRs = 64
const MaxNameBytes = 255

var ErrMalformed = errors.New("malformed DNS message")
var ErrCapExceeded = errors.New("DNS parser cap exceeded")

type SOA struct {
	MName   string
	RName   string
	Serial  uint32
	Refresh uint32
	Retry   uint32
	Expire  uint32
	Minimum uint32
}
type RR struct {
	Name  string
	Type  RRType
	Class uint16
	TTL   uint32
	Data  []byte
	SOA   *SOA   `json:"-"`
	CNAME string `json:"-"`
}
type Message struct {
	ID                             uint16
	Flags                          uint16
	Question                       string
	QuestionType                   RRType
	Answers, Authority, Additional []RR
}

func BuildQuery(name string, typ RRType) ([]byte, uint16, error) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if len(name) == 0 || len(name) > 253 {
		return nil, 0, errors.New("invalid DNS name")
	}
	var b [2]byte
	if _, e := rand.Read(b[:]); e != nil {
		return nil, 0, e
	}
	id := binary.BigEndian.Uint16(b[:])
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out, id)
	binary.BigEndian.PutUint16(out[2:], 0x0100)
	binary.BigEndian.PutUint16(out[4:], 1)
	binary.BigEndian.PutUint16(out[10:], 1)
	for _, l := range strings.Split(name, ".") {
		if len(l) == 0 || len(l) > 63 {
			return nil, 0, errors.New("invalid DNS label")
		}
		for i := 0; i < len(l); i++ {
			if l[i] < 33 || l[i] > 126 || l[i] == '\\' {
				return nil, 0, errors.New("invalid DNS label byte")
			}
		}
		out = append(out, byte(len(l)))
		out = append(out, l...)
	}
	out = append(out, 0, byte(typ>>8), byte(typ), 0, 1)
	// EDNS0 payload 1232, DO intentionally clear.
	out = append(out, 0, byte(TypeOPT>>8), byte(TypeOPT), 4, 0xd0, 0, 0, 0, 0, 0, 0)
	return out, id, nil
}

func ParseMessage(b []byte, expectedID uint16, qname string, qtype RRType) (Message, error) {
	m, err := parseMessage(b, expectedID, qname, qtype)
	if err != nil {
		return m, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	return m, nil
}

func parseMessage(b []byte, expectedID uint16, qname string, qtype RRType) (Message, error) {
	var m Message
	if len(b) < 12 {
		return m, errors.New("DNS message length outside bounds")
	}
	if len(b) > MaxMessage {
		return m, fmt.Errorf("%w: DNS message length outside bounds", ErrCapExceeded)
	}
	m.ID = binary.BigEndian.Uint16(b)
	if m.ID != expectedID {
		return m, errors.New("DNS transaction ID mismatch")
	}
	m.Flags = binary.BigEndian.Uint16(b[2:])
	if m.Flags&0x8000 == 0 {
		return m, errors.New("DNS packet is not a response")
	}
	if (m.Flags>>11)&15 != uint16(OpcodeQuery) {
		return m, errors.New("DNS opcode mismatch")
	}
	qd := int(binary.BigEndian.Uint16(b[4:]))
	an := int(binary.BigEndian.Uint16(b[6:]))
	ns := int(binary.BigEndian.Uint16(b[8:]))
	ar := int(binary.BigEndian.Uint16(b[10:]))
	if qd != 1 {
		return m, errors.New("DNS section count exceeds cap")
	}
	if an > MaxRRs || ns > MaxRRs || ar > MaxRRs {
		return m, fmt.Errorf("%w: DNS section count exceeds cap", ErrCapExceeded)
	}
	p := 12
	knownNames := map[int]bool{}
	name, next, e := readName(b, p, knownNames)
	if e != nil {
		return m, e
	}
	p = next
	if p+4 > len(b) {
		return m, errors.New("truncated DNS question")
	}
	typ := RRType(binary.BigEndian.Uint16(b[p:]))
	class := binary.BigEndian.Uint16(b[p+2:])
	p += 4
	if !strings.EqualFold(name, strings.TrimSuffix(qname, ".")) || typ != qtype || class != 1 {
		return m, errors.New("DNS question mismatch")
	}
	m.Question = name
	m.QuestionType = typ
	sections := []*[]RR{&m.Answers, &m.Authority, &m.Additional}
	counts := []int{an, ns, ar}
	for si, count := range counts {
		for i := 0; i < count; i++ {
			owner, end, err := readName(b, p, knownNames)
			if err != nil {
				return m, err
			}
			p = end
			if p+10 > len(b) {
				return m, errors.New("truncated DNS RR header")
			}
			rt := RRType(binary.BigEndian.Uint16(b[p:]))
			cl := binary.BigEndian.Uint16(b[p+2:])
			ttl := binary.BigEndian.Uint32(b[p+4:])
			n := int(binary.BigEndian.Uint16(b[p+8:]))
			p += 10
			if n > len(b)-p {
				return m, errors.New("DNS RDLENGTH exceeds message")
			}
			dataStart := p
			dataEnd := p + n
			data := append([]byte(nil), b[p:dataEnd]...)
			p += n
			rr := RR{Name: owner, Type: rt, Class: cl, TTL: ttl, Data: data}
			if rt == TypeSOA {
				soa, err := parseSOA(b, dataStart, dataEnd, knownNames)
				if err != nil {
					return m, err
				}
				rr.SOA = soa
			} else if rt == TypeCNAME {
				target, end, err := readName(b, dataStart, knownNames)
				if err != nil || end != dataEnd {
					return m, errors.New("invalid CNAME RDLENGTH")
				}
				rr.CNAME = target
			}
			*sections[si] = append(*sections[si], rr)
		}
	}
	if p != len(b) {
		return m, errors.New("trailing DNS message bytes")
	}
	return m, nil
}

func parseSOA(b []byte, start, end int, known map[int]bool) (*SOA, error) {
	if start < 0 || end > len(b) || start >= end {
		return nil, errors.New("invalid SOA RDATA bounds")
	}
	mname, p, err := readName(b, start, known)
	if err != nil || p > end {
		return nil, errors.New("invalid SOA primary name")
	}
	rname, p, err := readName(b, p, known)
	if err != nil || p > end {
		return nil, errors.New("invalid SOA responsible name")
	}
	if p+20 != end {
		return nil, errors.New("invalid SOA RDLENGTH")
	}
	return &SOA{MName: mname, RName: rname, Serial: binary.BigEndian.Uint32(b[p:]), Refresh: binary.BigEndian.Uint32(b[p+4:]), Retry: binary.BigEndian.Uint32(b[p+8:]), Expire: binary.BigEndian.Uint32(b[p+12:]), Minimum: binary.BigEndian.Uint32(b[p+16:])}, nil
}

// QuestionMatches validates transaction identity and the echoed question
// without requiring a complete answer section from a truncated UDP response.
func QuestionMatches(b []byte, id uint16, qname string, qtype RRType) bool {
	if len(b) < 12 || len(b) > MaxMessage || binary.BigEndian.Uint16(b) != id || binary.BigEndian.Uint16(b[4:]) != 1 || binary.BigEndian.Uint16(b[2:])&0x8000 == 0 || (binary.BigEndian.Uint16(b[2:])>>11)&15 != 0 {
		return false
	}
	name, p, err := readName(b, 12, map[int]bool{})
	if err != nil || !strings.EqualFold(name, strings.TrimSuffix(qname, ".")) || p+4 > len(b) {
		return false
	}
	return RRType(binary.BigEndian.Uint16(b[p:])) == qtype && binary.BigEndian.Uint16(b[p+2:]) == 1
}

func readName(b []byte, start int, known map[int]bool) (string, int, error) {
	labels := make([]string, 0, 8)
	p := start
	end := -1
	hops := 0
	wireBytes := 1 // Include the terminating root label.
	for {
		if p >= len(b) {
			return "", 0, errors.New("DNS name exceeds message")
		}
		c := b[p]
		if c&0xc0 == 0xc0 {
			if p+1 >= len(b) {
				return "", 0, errors.New("truncated DNS pointer")
			}
			ptr := int(c&0x3f)<<8 | int(b[p+1])
			if ptr >= p || !known[ptr] {
				return "", 0, errors.New("DNS compression pointer is not a prior name boundary")
			}
			if end < 0 {
				end = p + 2
			}
			hops++
			if hops > 32 {
				return "", 0, fmt.Errorf("%w: DNS pointer hop cap exceeded", ErrCapExceeded)
			}
			p = ptr
			continue
		}
		if c&0xc0 != 0 {
			return "", 0, errors.New("reserved DNS label encoding")
		}
		p++
		if c == 0 {
			if end < 0 {
				end = p
			}
			break
		}
		known[p-1] = true
		n := int(c)
		if n > 63 || p+n > len(b) {
			return "", 0, errors.New("invalid DNS label length")
		}
		wireBytes += n + 1
		if wireBytes > MaxNameBytes || len(labels) >= 127 {
			return "", 0, fmt.Errorf("%w: DNS name cap exceeded", ErrCapExceeded)
		}
		for _, x := range b[p : p+n] {
			if x < 33 || x > 126 || x == '.' || x == '\\' {
				return "", 0, errors.New("invalid DNS label byte")
			}
		}
		labels = append(labels, string(b[p:p+n]))
		p += n
	}
	name := strings.Join(labels, ".")
	if len(name) > MaxNameBytes-2 {
		return "", 0, fmt.Errorf("DNS name cap exceeded")
	}
	return name, end, nil
}
