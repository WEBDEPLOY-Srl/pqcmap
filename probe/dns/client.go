// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

var ErrResolverConfigCap = errors.New("resolv.conf cap exceeded")
var ErrResolverConfigMalformed = errors.New("invalid resolv.conf")

type Client struct {
	Socket   Dialer
	Resolver string
	Timeout  time.Duration
}

func (c Client) Query(ctx context.Context, name string, typ RRType) (Message, error) {
	packet, id, err := BuildQuery(name, typ)
	if err != nil {
		return Message{}, err
	}
	if c.Socket == nil {
		return Message{}, errors.New("DNS dialer is required")
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	deadline := time.Now().Add(timeout)
	if parent, ok := ctx.Deadline(); ok && parent.Before(deadline) {
		deadline = parent
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		conn, e := dial(ctx, c.Socket, string(TransportUDP), c.Resolver)
		if e != nil {
			last = e
			continue
		}
		_ = conn.SetDeadline(deadline)
		if _, e = conn.Write(packet); e != nil {
			last = e
			conn.Close()
			continue
		}
		buf := make([]byte, 2048)
		n, e := conn.Read(buf)
		conn.Close()
		if e != nil {
			last = e
			continue
		}
		if n > 1232 && QuestionMatches(buf[:n], id, name, typ) {
			return c.queryTCP(ctx, packet, name, typ, id, deadline)
		}
		if n > 1232 {
			last = errors.New("DNS transaction ID or question mismatch")
			continue
		}
		if n >= 12 && binary.BigEndian.Uint16(buf[2:])&0x0200 != 0 && QuestionMatches(buf[:n], id, name, typ) {
			return c.queryTCP(ctx, packet, name, typ, id, deadline)
		}
		m, e := ParseMessage(buf[:n], id, name, typ)
		if e != nil {
			last = e
			continue
		}
		if m.Flags&0x0200 != 0 {
			return c.queryTCP(ctx, packet, name, typ, id, deadline)
		}
		return m, rcodeError(m)
	}
	if last == nil {
		last = context.DeadlineExceeded
	}
	return Message{}, last
}

func rcodeError(m Message) error {
	switch RCode(m.Flags & 0x000f) {
	case RCodeSuccess, RCodeNameError:
		return nil
	case RCodeServerFailure:
		return ErrResolverSERVFAIL
	case RCodeRefused:
		return ErrResolverREFUSED
	default:
		return fmt.Errorf("%w: %d", ErrResolverRCODE, m.Flags&0x000f)
	}
}

func (c Client) queryTCP(ctx context.Context, packet []byte, name string, typ RRType, id uint16, deadline time.Time) (Message, error) {
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		conn, e := dial(ctx, c.Socket, string(TransportTCP), c.Resolver)
		if e != nil {
			last = e
			continue
		}
		_ = conn.SetDeadline(deadline)
		q := make([]byte, 2+len(packet))
		binary.BigEndian.PutUint16(q, uint16(len(packet)))
		copy(q[2:], packet)
		_, e = conn.Write(q)
		var h [2]byte
		if e == nil {
			_, e = io.ReadFull(conn, h[:])
		}
		n := int(binary.BigEndian.Uint16(h[:]))
		if e == nil && n > MaxMessage {
			e = fmt.Errorf("%w: DNS TCP message length outside bounds", ErrCapExceeded)
		}
		if e == nil && n < 12 {
			e = fmt.Errorf("%w: DNS TCP message length outside bounds", ErrMalformed)
		}
		var b []byte
		if e == nil {
			b = make([]byte, n)
			_, e = io.ReadFull(conn, b)
		}
		conn.Close()
		if e != nil {
			last = e
			continue
		}
		m, e := ParseMessage(b, id, name, typ)
		if e == nil {
			return m, rcodeError(m)
		}
		last = e
	}
	if last == nil {
		last = context.DeadlineExceeded
	}
	return Message{}, fmt.Errorf("DNS TCP query failed: %w", last)
}

// ResolverFromFile parses at most three numeric nameserver entries.
func ResolverFromFile(data []byte) ([]string, error) {
	servers, _, err := ResolverFromFileDetailed(data)
	return servers, err
}

func ResolverFromFileDetailed(data []byte) ([]string, []string, error) {
	if len(data) > 64*1024 {
		return nil, nil, ErrResolverConfigCap
	}
	lines := 0
	out := []string{}
	notices := []string{}
	for start := 0; start < len(data); {
		end := start
		for end < len(data) && data[end] != '\n' {
			end++
		}
		lines++
		if lines > 1024 {
			return nil, notices, ErrResolverConfigCap
		}
		line := string(data[start:end])
		start = end + 1
		if i := len(line); i > 0 {
			for j, c := range line {
				if c == '#' || c == ';' {
					i = j
					break
				}
			}
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			ip, err := netip.ParseAddr(fields[1])
			if err != nil {
				notices = append(notices, fmt.Sprintf("resolv.conf line %d skipped: invalid nameserver address", lines))
				continue
			}
			addr := net.JoinHostPort(ip.String(), "53")
			out = append(out, addr)
			if len(out) == 3 {
				return out, notices, nil
			}
		}
	}
	if len(out) == 0 {
		return nil, notices, ErrResolverConfigMalformed
	}
	return out, notices, nil
}
