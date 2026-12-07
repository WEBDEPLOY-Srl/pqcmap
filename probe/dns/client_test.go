// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

type recordingDialer struct {
	mu      sync.Mutex
	calls   []string
	allowed string
}

func (d *recordingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if address != d.allowed {
		return nil, io.ErrUnexpectedEOF
	}
	d.calls = append(d.calls, network)
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func TestQueryTCUsesTCPAndConfiguredResolverOnly(t *testing.T) {
	udp, tcp, addr := listenDNSFake(t)
	defer udp.Close()
	defer tcp.Close()
	go func() {
		buf := make([]byte, 2048)
		n, a, e := udp.ReadFrom(buf)
		if e != nil {
			return
		}
		resp := responseForQuery(buf[:n], 0x8380)
		_, _ = udp.WriteTo(resp, a)
	}()
	go func() {
		c, e := tcp.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		var h [2]byte
		if _, e = io.ReadFull(c, h[:]); e != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(h[:]))
		if _, e = io.ReadFull(c, q); e != nil {
			return
		}
		r := responseWithTXT(q)
		binary.BigEndian.PutUint16(h[:], uint16(len(r)))
		_, _ = c.Write(h[:])
		_, _ = c.Write(r)
	}()
	d := &recordingDialer{allowed: addr}
	client := Client{Socket: d, Resolver: addr, Timeout: time.Second}
	m, err := client.Query(context.Background(), "example.test", TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	if m.Question != "example.test" || len(m.Answers) != 1 || string(m.Answers[0].Data) != "\x01x" {
		t.Fatalf("unexpected DNS response: %+v", m)
	}
	if len(d.calls) != 2 || d.calls[0] != string(TransportUDP) || d.calls[1] != string(TransportTCP) {
		t.Fatalf("transports = %v", d.calls)
	}
}

func listenDNSFake(t *testing.T) (net.PacketConn, net.Listener, string) {
	t.Helper()
	for i := 0; i < 32; i++ {
		udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := udp.LocalAddr().String()
		tcp, err := net.Listen("tcp4", addr)
		if err == nil {
			return udp, tcp, addr
		}
		_ = udp.Close()
	}
	t.Fatal("could not reserve matching ephemeral UDP/TCP fake resolver ports")
	return nil, nil, ""
}

func TestQueryDropsIDMismatchAndRetriesOnlyConfiguredUDPResolver(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	addr := pc.LocalAddr().String()
	go func() {
		buf := make([]byte, 2048)
		for i := 0; i < 2; i++ {
			n, a, e := pc.ReadFrom(buf)
			if e != nil {
				return
			}
			response := responseForQuery(buf[:n], 0x8180)
			binary.BigEndian.PutUint16(response, binary.BigEndian.Uint16(response)+1)
			_, _ = pc.WriteTo(response, a)
		}
	}()
	d := &recordingDialer{allowed: addr}
	client := Client{Socket: d, Resolver: addr, Timeout: time.Second}
	if _, err := client.Query(context.Background(), "example.test", TypeTXT); err == nil {
		t.Fatal("accepted mismatched response ID")
	}
	if len(d.calls) != 2 || d.calls[0] != string(TransportUDP) || d.calls[1] != string(TransportUDP) {
		t.Fatalf("unexpected dials %v", d.calls)
	}
}

func TestBuildQueryUsesBoundedEDNSWithoutDO(t *testing.T) {
	q, id, err := BuildQuery("example.test", TypeDNSKEY)
	if err != nil {
		t.Fatal(err)
	}
	if binary.BigEndian.Uint16(q) != id || binary.BigEndian.Uint16(q[4:]) != 1 || binary.BigEndian.Uint16(q[10:]) != 1 {
		t.Fatalf("bad DNS query header %x", q[:12])
	}
	opt := len(q) - 11
	if q[opt] != 0 || binary.BigEndian.Uint16(q[opt+1:]) != uint16(TypeOPT) || binary.BigEndian.Uint16(q[opt+3:]) != 1232 || binary.BigEndian.Uint32(q[opt+5:]) != 0 {
		t.Fatalf("bad EDNS OPT or DO bit: %x", q[opt:])
	}
}

func TestParseMessageRejectsPointerIntoRRData(t *testing.T) {
	query, _, err := BuildQuery("example.test", TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	q := responseForQuery(query, 0x8180)
	binary.BigEndian.PutUint16(q[6:], 2)
	// First answer carries opaque data that resembles a DNS name. The next
	// owner pointer must not treat that OPT RDATA as a compression target.
	first := len(q)
	q = append(q, 0, 0, 41, 4, 0xd0, 0, 0, 0, 0, 0, 4, 1, 'x', 0, 0)
	target := first + 11
	q = append(q, 0xc0, byte(target), 0, 16, 0, 1, 0, 0, 0, 0, 0, 0)
	if _, err := ParseMessage(q, binary.BigEndian.Uint16(q), "example.test", TypeTXT); err == nil {
		t.Fatal("accepted pointer into opaque RR data")
	}
}

func TestParseMessageDecodesCNAMEAlias(t *testing.T) {
	query, _, err := BuildQuery("s1._domainkey.example.org", TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	response := responseForQuery(query, 0x8180)
	binary.BigEndian.PutUint16(response[6:], 1)
	owner := wireName("s1._domainkey.example.org")
	target := wireName("selector.mail.example.net")
	rr := append(owner, byte(TypeCNAME>>8), byte(TypeCNAME), 0, 1, 0, 0, 0, 0, byte(len(target)>>8), byte(len(target)))
	response = append(response, rr...)
	response = append(response, target...)
	message, err := ParseMessage(response, binary.BigEndian.Uint16(response), "s1._domainkey.example.org", TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	if len(message.Answers) != 1 || message.Answers[0].CNAME != "selector.mail.example.net" {
		t.Fatalf("CNAME=%+v", message.Answers)
	}
}

func TestParseMessageRejectsMismatchesAndBounds(t *testing.T) {
	query, _, err := BuildQuery("example.test", TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	good := responseForQuery(query, 0x8180)
	if _, err := ParseMessage(good, binary.BigEndian.Uint16(good)+1, "example.test", TypeTXT); err == nil {
		t.Fatal("accepted mismatched ID")
	}
	if _, err := ParseMessage(good, binary.BigEndian.Uint16(good), "other.test", TypeTXT); err == nil {
		t.Fatal("accepted mismatched question")
	}
	count := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(count[6:], 5000)
	if _, err := ParseMessage(count, binary.BigEndian.Uint16(count), "example.test", TypeTXT); err == nil {
		t.Fatal("accepted RR count over cap")
	}
	rdlength := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(rdlength[6:], 1)
	rdlength = append(rdlength, 0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 0, 0, 4, 1)
	if _, err := ParseMessage(rdlength, binary.BigEndian.Uint16(rdlength), "example.test", TypeTXT); err == nil {
		t.Fatal("accepted RDLENGTH beyond packet")
	}
	labels := make([]byte, 12)
	binary.BigEndian.PutUint16(labels, binary.BigEndian.Uint16(good))
	binary.BigEndian.PutUint16(labels[2:], 0x8180)
	binary.BigEndian.PutUint16(labels[4:], 1)
	for i := 0; i < 300; i++ {
		labels = append(labels, 1, 'a')
	}
	labels = append(labels, 0, 0, 16, 0, 1)
	if _, err := ParseMessage(labels, binary.BigEndian.Uint16(labels), "example.test", TypeTXT); err == nil {
		t.Fatal("accepted overlong label count")
	}
}

func TestParseMessageRejectsForwardAndLoopingCompressionPointers(t *testing.T) {
	query, _, err := BuildQuery("example.test", TypeTXT)
	if err != nil {
		t.Fatal(err)
	}
	for name, offset := range map[string]byte{"loop": 0x0c, "forward": 0xff} {
		response := responseForQuery(query, 0x8180)
		response[12] = 0xc0
		response[13] = offset
		if _, err := ParseMessage(response, binary.BigEndian.Uint16(response), "example.test", TypeTXT); err == nil {
			t.Errorf("accepted %s compression pointer", name)
		}
	}
	if _, err := ParseMessage(make([]byte, 70_000), 0, "example.test", TypeTXT); err == nil {
		t.Fatal("accepted a 70,000-byte DNS message")
	}
}

func TestResolverFromFileAcceptsIPv6ZoneAndCapsServers(t *testing.T) {
	servers, err := ResolverFromFile([]byte("# fixture\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nnameserver 2001:db8::1\nnameserver 192.0.2.54\noptions timeout:1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 3 || servers[1] != "[fe80::1%eth0]:53" {
		t.Fatalf("servers=%v", servers)
	}
}

func TestResolverFromFileSkipsBadNameserverAndKeepsNotice(t *testing.T) {
	servers, notices, err := ResolverFromFileDetailed([]byte("# managed by systemd\noptions timeout:2 attempts:3\nnameserver invalid.example\nnameserver 192.0.2.53 # fallback\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(servers) != 1 || servers[0] != "192.0.2.53:53" {
		t.Fatalf("servers=%v", servers)
	}
	if len(notices) != 1 || !strings.Contains(notices[0], "line 3 skipped") {
		t.Fatalf("notices=%v", notices)
	}
}

func responseForQuery(q []byte, flags uint16) []byte {
	p := 12
	for {
		n := int(q[p])
		p++
		if n == 0 {
			break
		}
		p += n
	}
	p += 4
	r := append([]byte(nil), q[:p]...)
	binary.BigEndian.PutUint16(r[2:], flags)
	binary.BigEndian.PutUint16(r[6:], 0)
	binary.BigEndian.PutUint16(r[8:], 0)
	binary.BigEndian.PutUint16(r[10:], 0)
	return r
}

func responseWithTXT(q []byte) []byte {
	r := responseForQuery(q, 0x8180)
	binary.BigEndian.PutUint16(r[6:], 1)
	return append(r, 0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 0, 0, 2, 1, 'x')
}

func TestSOAParserValidatesNamesAndTimers(t *testing.T) {
	q, _, err := BuildQuery("example.test", TypeSOA)
	if err != nil {
		t.Fatal(err)
	}
	response := responseForQuery(q, 0x8180)
	binary.BigEndian.PutUint16(response[6:], 1)
	rdata := append(wireName("ns.example.test"), wireName("hostmaster.example.test")...)
	for _, n := range []uint32{1, 2, 3, 4, 5} {
		rdata = binary.BigEndian.AppendUint32(rdata, n)
	}
	response = append(response, 0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 0, byte(len(rdata)>>8), byte(len(rdata)))
	response = append(response, rdata...)
	m, err := ParseMessage(response, binary.BigEndian.Uint16(response), "example.test", TypeSOA)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Answers) != 1 || m.Answers[0].SOA == nil || m.Answers[0].SOA.Serial != 1 || m.Answers[0].SOA.Minimum != 5 {
		t.Fatalf("SOA=%+v", m.Answers)
	}
	malformed := append([]byte(nil), response...)
	rdlengthAt := len(response) - len(rdata) - 2
	binary.BigEndian.PutUint16(malformed[rdlengthAt:], uint16(len(rdata)-1))
	malformed = malformed[:len(malformed)-1]
	if _, err := ParseMessage(malformed, binary.BigEndian.Uint16(malformed), "example.test", TypeSOA); err == nil {
		t.Fatal("accepted malformed SOA length")
	}
}

func TestQuerySharesDeadlineAcrossUDPAndTCP(t *testing.T) {
	udp, tcp, addr := listenDNSFake(t)
	defer udp.Close()
	defer tcp.Close()
	go func() {
		buf := make([]byte, 2048)
		n, peer, err := udp.ReadFrom(buf)
		if err != nil {
			return
		}
		response := responseForQuery(buf[:n], 0x8380)
		_, _ = udp.WriteTo(response, peer)
	}()
	go func() {
		conn, err := tcp.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var size [2]byte
		if _, err = io.ReadFull(conn, size[:]); err != nil {
			return
		}
		query := make([]byte, binary.BigEndian.Uint16(size[:]))
		_, _ = io.ReadFull(conn, query)
		time.Sleep(250 * time.Millisecond)
	}()
	start := time.Now()
	_, err := (Client{Socket: &recordingDialer{allowed: addr}, Resolver: addr, Timeout: 100 * time.Millisecond}).Query(context.Background(), "example.test", TypeTXT)
	if err == nil {
		t.Fatal("expected silent TCP timeout")
	}
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("UDP and TCP attempts exceeded shared deadline: %s", elapsed)
	}
}

func TestQueryMapsSERVFAILAndREFUSED(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags uint16
		want  error
	}{{"servfail", 0x8182, ErrResolverSERVFAIL}, {"refused", 0x8185, ErrResolverREFUSED}} {
		t.Run(tc.name, func(t *testing.T) {
			pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			addr := pc.LocalAddr().String()
			go func() {
				buf := make([]byte, 2048)
				n, peer, readErr := pc.ReadFrom(buf)
				if readErr == nil {
					_, _ = pc.WriteTo(responseForQuery(buf[:n], tc.flags), peer)
				}
			}()
			_, err = (Client{Socket: &recordingDialer{allowed: addr}, Resolver: addr, Timeout: time.Second}).Query(context.Background(), "example.test", TypeTXT)
			if !errors.Is(err, tc.want) {
				t.Fatalf("Query error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestReadNameWireLengthAndLabelPresentation(t *testing.T) {
	valid := append(wireLabel(63), wireLabel(63)...)
	valid = append(valid, wireLabel(63)...)
	valid = append(valid, wireLabel(61)...)
	valid = append(valid, 0)
	if _, end, err := readName(valid, 0, map[int]bool{}); err != nil || end != len(valid) {
		t.Fatalf("255-byte wire name: end=%d err=%v", end, err)
	}
	invalid := append(wireLabel(63), wireLabel(63)...)
	invalid = append(invalid, wireLabel(63)...)
	invalid = append(invalid, wireLabel(62)...)
	invalid = append(invalid, 0)
	if _, _, err := readName(invalid, 0, map[int]bool{}); err == nil {
		t.Fatal("accepted 256-byte DNS wire name")
	}
	for _, label := range []byte{'.', '\\'} {
		b := []byte{1, label, 0}
		if _, _, err := readName(b, 0, map[int]bool{}); err == nil {
			t.Fatalf("accepted presentation delimiter %q inside label", label)
		}
	}
}

func wireLabel(n int) []byte {
	out := make([]byte, n+1)
	out[0] = byte(n)
	for i := 1; i < len(out); i++ {
		out[i] = 'a'
	}
	return out
}

func wireName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}
