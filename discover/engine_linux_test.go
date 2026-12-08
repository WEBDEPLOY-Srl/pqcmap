// SPDX-License-Identifier: Apache-2.0

//go:build linux

package discover

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover/names"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/ldap"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/mysql"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/pgwire"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// redirectDialer records every address asked for and connects only to the
// addresses its route function maps to a fake; everything else is refused
// without touching the network.
type redirectDialer struct {
	mu    sync.Mutex
	asked []string
	route func(string) string
}

var errRefused = errors.New("refused by test dialer")

func (d *redirectDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.asked = append(d.asked, address)
	d.mu.Unlock()
	to := d.route(address)
	if to == "" {
		return nil, errRefused
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, to)
}

func (d *redirectDialer) dialed(address string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	n := 0
	for _, a := range d.asked {
		if a == address {
			n++
		}
	}
	return n
}

// prefixAccess runs the real walk on a fixture tree mounted under base and
// records every path the engine asked to open.
type prefixAccess struct {
	base   string
	mu     sync.Mutex
	opened []string
	globs  []string
}

func (p *prefixAccess) prefixed(roots []string) []string {
	out := make([]string, len(roots))
	for i, r := range roots {
		out[i] = p.base + r
	}
	return out
}

func (p *prefixAccess) Open(path string, roots []string) (*os.File, string, Reason, error) {
	p.mu.Lock()
	p.opened = append(p.opened, path)
	p.mu.Unlock()
	f, resolved, reason, err := OpenUnderRoots(p.base+path, p.prefixed(roots))
	return f, strings.TrimPrefix(resolved, p.base), reason, err
}

func (p *prefixAccess) Glob(pattern string, roots []string) GlobResult {
	p.mu.Lock()
	p.globs = append(p.globs, pattern)
	p.mu.Unlock()
	res := Glob(p.base+pattern, p.prefixed(roots))
	for i, m := range res.Matches {
		res.Matches[i] = strings.TrimPrefix(m, p.base)
	}
	if res.Err != nil {
		res.Err.Component = strings.TrimPrefix(res.Err.Component, p.base)
	}
	return res
}

func (p *prefixAccess) touched(prefix string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range append(append([]string{}, p.opened...), p.globs...) {
		if strings.HasPrefix(s, prefix) {
			return true
		}
	}
	return false
}

func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, _ := strconv.Atoi(p)
	return n
}

func sshFake(t *testing.T) string {
	return fakeServer(t, func(_ int, c net.Conn) {
		_, _ = io.WriteString(c, "SSH-2.0-OpenSSH_10.2\r\n")
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, _ = io.Copy(io.Discard, c)
	})
}

func garbageFake(t *testing.T) string {
	return fakeServer(t, func(_ int, c net.Conn) { _, _ = io.WriteString(c, "?? hello\r\n") })
}

func loopback(port int) RawSocket {
	return RawSocket{Proto: report.SocketTCP, Addr: netip.AddrFrom4([4]byte{127, 0, 0, 1}), Port: port, NetNS: string(NetNSHost)}
}

func uncheckedSet(us []report.Unchecked) []string {
	var out []string
	for _, u := range us {
		out = append(out, fmt.Sprintf("%s|%s|%s|%s", u.Kind, u.Subject, u.Reason, u.Detail))
	}
	sort.Strings(out)
	return out
}

func candidateIDs(cs []Candidate) []string {
	var out []string
	for _, c := range cs {
		out = append(out, c.ID)
	}
	sort.Strings(out)
	return out
}

func testSchemes() map[catalog.Scheme]bool {
	return map[catalog.Scheme]bool{catalog.SchemeTLS: true, catalog.SchemeSSH: true}
}

var wireguardRootOnlyTool = catalog.Tool{ID: catalog.ToolWireGuardConfig, Kind: catalog.KindLocal, Detection: catalog.Detection{
	RootOnly: []string{"/etc/wireguard/*.conf"}, Roots: []string{"/etc/wireguard"},
}}

func TestLocalDiscoveryNonRoot(t *testing.T) {
	ssh := sshFake(t)
	tlsAddr := tlsFake(t, "example.org", "www.example.org")
	smtpRec := &lineRecorder{}
	smtp := smtpFake(t, "220 mail.example.org ESMTP\r\n", "250 mail.example.org\r\n", smtpRec)
	garbage := garbageFake(t)
	pSSH, pTLS, pSMTP, pGarbage := portOf(t, ssh), portOf(t, tlsAddr), portOf(t, smtp), portOf(t, garbage)

	base := fixture(t)
	writeFile(t, base+"/etc/caddy/Caddyfile", fmt.Sprintf("www.example.org:%d {\n}\n*.wild.example.org {\n}\n", pTLS), 0o644)
	writeFile(t, base+"/etc/wireguard/wg0.conf", "[Interface]\n", 0o600)
	writeFile(t, base+"/etc/hostname", "testhost\n", 0o644)
	fa := &prefixAccess{base: base}

	any6 := RawSocket{Proto: report.SocketTCP, Addr: netip.IPv6Loopback(), Port: pSSH, NetNS: string(NetNSHost)}
	raw := []RawSocket{
		loopback(pSSH), any6,
		{Proto: report.SocketTCP, Addr: netip.IPv4Unspecified(), Port: pTLS, NetNS: string(NetNSHost)},
		loopback(pSMTP), loopback(pGarbage), loopback(2019),
		{Proto: report.SocketUDP, Addr: netip.IPv4Unspecified(), Port: 51820, NetNS: string(NetNSHost)},
		loopback(pSSH),
	}
	d := &redirectDialer{route: func(a string) string {
		if a == netip.AddrPortFrom(netip.IPv6Loopback(), uint16(pSSH)).String() {
			return ssh
		}
		if strings.HasPrefix(a, "127.0.0.1:") && a != "127.0.0.1:2019" {
			return a
		}
		return ""
	}}
	flag, err := ParseNameFlag("example.org:" + strconv.Itoa(pTLS))
	if err != nil {
		t.Fatal(err)
	}
	opt := Options{
		Privilege:  fakePrivilege{euid: 1000, proc: "/nonexistent"},
		LocalAddrs: noLocalAddrs,
		Files:      fa,
		Sockets:    func(string) ([]RawSocket, []report.Unchecked, error) { return raw, nil, nil },
		Sniffer:    &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait},
		Names:      []names.Name{flag},
		Tools:      append(append([]catalog.Tool{}, catalog.Default.Tools...), wireguardRootOnlyTool),
		Schemes:    testSchemes(),
		Hostname:   "testhost",
	}
	res := Local(context.Background(), opt)
	if res.Privilege != report.PrivilegeDefault {
		t.Fatalf("privilege %s", res.Privilege)
	}
	wantIDs := []string{
		TargetID(catalog.SchemeSSH, "testhost", pSSH),
		TargetID(catalog.SchemeTLS, "example.org", pTLS),
		TargetID(catalog.SchemeTLS, "www.example.org", pTLS),
	}
	sort.Strings(wantIDs)
	if got := candidateIDs(res.Candidates); fmt.Sprint(got) != fmt.Sprint(wantIDs) {
		t.Fatalf("candidates %v\nwant %v", got, wantIDs)
	}
	for _, c := range res.Candidates {
		if c.Source != report.TargetSourceDiscovery || c.Host == nil || *c.Host != "testhost" {
			t.Fatalf("candidate %+v", c)
		}
		if c.Scheme == catalog.SchemeTLS && c.Dial != "127.0.0.1:"+strconv.Itoa(pTLS) {
			t.Fatalf("tls dial %s", c.Dial)
		}
	}
	want := []string{
		fmt.Sprintf("socket|tcp 127.0.0.1:%d|no_tool|smtp; no tool is registered for it", pSMTP),
		fmt.Sprintf("socket|tcp 127.0.0.1:%d|unknown_protocol|banner ?? hello", pGarbage),
		"socket|tcp 127.0.0.1:2019|no_tool|" + CaddyAdminDetail,
		"udp|udp 0.0.0.0:51820|udp_not_probeable|wireguard",
		"name|*.wild.example.org|tls_name_unknown|wildcard",
		"package|package manager|unsupported_package_manager|no dpkg or pacman database found",
	}
	sort.Strings(want)
	if got := uncheckedSet(res.Unchecked); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("unchecked\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if d.dialed("127.0.0.1:2019") != 0 {
		t.Fatalf("dialed an excluded port: %v", d.asked)
	}
	waitLines(t, smtpRec, 2)
	if lines := smtpRec.get(); len(lines) != 2 || lines[1] != "QUIT" {
		t.Fatalf("smtp lines %q", lines)
	}
	inv := res.Inventory
	if len(inv.Sockets) != 7 || inv.Hostname != "testhost" || inv.Names.Count != 2 || fmt.Sprint(inv.Names.Sources) != "[flag caddyfile]" {
		t.Fatalf("inventory sockets=%d names=%+v", len(inv.Sockets), inv.Names)
	}
	ident := map[string]report.SocketIdentified{}
	for _, s := range inv.Sockets {
		ident[fmt.Sprintf("%s %s", s.Bind, strconv.Itoa(s.Port))] = s.Identified
		if s.Port == pTLS && len(s.Targets) != 2 {
			t.Fatalf("tls socket targets %v", s.Targets)
		}
		if s.Process != nil {
			t.Fatal("process mapped in a non-root run")
		}
	}
	if ident["127.0.0.1 2019"] != report.IdentifiedExcluded || ident["0.0.0.0 51820"] != report.IdentifiedSkipped || ident["::1 "+strconv.Itoa(pSSH)] != report.IdentifiedSSH {
		t.Fatalf("identified %v", ident)
	}
	if fa.touched("/etc/wireguard") {
		t.Fatal("non-root run opened a RootOnly path")
	}
	skipped := map[catalog.CoverageSource]catalog.SkippedReason{}
	for _, s := range res.Coverage.SourcesSkipped {
		skipped[s.Source] = s.Reason
	}
	for _, s := range []catalog.CoverageSource{catalog.SourceProcessMap, catalog.SourceNetNS, catalog.SourceWireGuardConfig, catalog.SourceLetsEncrypt, catalog.SourceSSLPrivate, catalog.SourceCaddyData} {
		if skipped[s] != catalog.CoverageRootRequired {
			t.Fatalf("source %s skipped as %q", s, skipped[s])
		}
	}
	if skipped[catalog.SourceNginx] != catalog.CoverageNotPresent || skipped[catalog.SourceDPKG] != catalog.CoverageNotPresent {
		t.Fatalf("skipped %v", skipped)
	}
	if fmt.Sprint(res.Coverage.SourcesExamined) != "[proc-net-tcp proc-net-udp caddyfile sniff-tcp]" {
		t.Fatalf("examined %v", res.Coverage.SourcesExamined)
	}
	if fmt.Sprint(res.Coverage.ProtocolsSupported) != "[tls ssh]" || len(res.Coverage.ProtocolsNotSupported) != len(catalog.OpenGaps()) || len(res.Coverage.Notes) != len(CoverageNotes) {
		t.Fatalf("coverage %+v", res.Coverage)
	}
}

func TestLocalQUICUsesResolvedUDP443NamesAndIdentifiesSocket(t *testing.T) {
	base := fixture(t)
	writeFile(t, base+"/etc/caddy/Caddyfile", "site-a.example.org {\n}\nsite-b.example.org {\n}\n", 0o644)
	fa := &prefixAccess{base: base}
	udp := RawSocket{Proto: report.SocketUDP, Addr: netip.MustParseAddr("127.0.0.1"), Port: 443, NetNS: string(NetNSHost)}
	opt := Options{
		Privilege: fakePrivilege{euid: 1000, proc: "/nonexistent"}, Files: fa,
		Sockets:    func(string) ([]RawSocket, []report.Unchecked, error) { return []RawSocket{udp}, nil, nil },
		LocalAddrs: noLocalAddrs, Tools: catalog.Default.Tools,
		Schemes: map[catalog.Scheme]bool{catalog.SchemeQUIC: true}, Hostname: "testhost",
	}
	result := Local(context.Background(), opt)
	if got := candidateIDs(result.Candidates); fmt.Sprint(got) != fmt.Sprint([]string{TargetID(catalog.SchemeQUIC, "site-a.example.org", 443), TargetID(catalog.SchemeQUIC, "site-b.example.org", 443)}) {
		t.Fatalf("QUIC candidates=%v", got)
	}
	for _, candidate := range result.Candidates {
		if candidate.SNI != "site-a.example.org" && candidate.SNI != "site-b.example.org" {
			t.Fatalf("candidate SNI=%q", candidate.SNI)
		}
	}
	if len(result.Inventory.Sockets) != 1 || result.Inventory.Sockets[0].Identified != report.IdentifiedQUIC {
		t.Fatalf("sockets=%+v", result.Inventory.Sockets)
	}
}

func TestLocalDiscoveryReportsOmittedNameCandidates(t *testing.T) {
	root := fixture(t)
	var caddyfile strings.Builder
	for i := 0; i < 4097; i++ {
		fmt.Fprintf(&caddyfile, "name-%d.example.org {\n}\n", i)
	}
	writeFile(t, root+names.CaddyfilePath, caddyfile.String(), 0o644)
	result := Local(context.Background(), Options{
		Privilege:  fakePrivilege{euid: 1000, proc: "/nonexistent"},
		Files:      &prefixAccess{base: root},
		Sockets:    func(string) ([]RawSocket, []report.Unchecked, error) { return nil, nil, nil },
		LocalAddrs: noLocalAddrs,
		Schemes:    testSchemes(),
		Hostname:   "testhost",
	})
	for _, unchecked := range result.Unchecked {
		if unchecked.Kind == report.UncheckedKindFile && unchecked.Subject == names.CaddyfilePath &&
			unchecked.Reason == report.UncheckedTruncated && strings.Contains(unchecked.Detail, "name candidates") {
			return
		}
	}
	t.Fatalf("missing source truncation note for capped name candidates: %+v", result.Unchecked)
}

func TestLocalDiscoveryB2MappingsFromProcFixture(t *testing.T) {
	skipBigEndian(t)
	pop3Address := fakeServer(t, func(_ int, connection net.Conn) {
		_ = connection.SetDeadline(time.Now().Add(time.Second))
		_, _ = io.WriteString(connection, "+OK ready\r\n")
		_, _ = io.Copy(io.Discard, connection)
	})
	ldapRequests := make(chan []byte, 2)
	ldapAfterReply := make(chan error, 2)
	ldapAddress := fakeServer(t, func(_ int, connection net.Conn) {
		_ = connection.SetDeadline(time.Now().Add(time.Second))
		request := make([]byte, len(ldap.StartTLSRequestWire))
		_, _ = io.ReadFull(connection, request)
		ldapRequests <- request
		_, _ = connection.Write(discoveryLDAPResponse(ldap.ResultSuccess))
		var extra [1]byte
		_, readErr := connection.Read(extra[:])
		ldapAfterReply <- readErr
	})
	pgsqlRequests := make(chan []byte, 2)
	pgsqlAfterReply := make(chan error, 2)
	pgsqlAddress := fakeServer(t, func(_ int, connection net.Conn) {
		_ = connection.SetDeadline(time.Now().Add(time.Second))
		request := make([]byte, len(pgwire.SSLRequestWire))
		_, _ = io.ReadFull(connection, request)
		pgsqlRequests <- request
		_, _ = connection.Write([]byte(string(pgwire.SSLResponseRefused)))
		var extra [1]byte
		_, readErr := connection.Read(extra[:])
		pgsqlAfterReply <- readErr
	})
	mysqlAfterGreeting := make(chan error, 2)
	mysqlAddress := fakeServer(t, func(_ int, connection net.Conn) {
		_ = connection.SetDeadline(time.Now().Add(time.Second))
		_, _ = connection.Write(discoveryMySQLGreeting())
		var extra [1]byte
		_, readErr := connection.Read(extra[:])
		mysqlAfterGreeting <- readErr
	})

	fixtureRoot := fixture(t)
	procRoot := t.TempDir()
	if err := os.MkdirAll(procRoot+"/net", 0o755); err != nil {
		t.Fatal(err)
	}
	var table strings.Builder
	table.WriteString(procHeader)
	ports := []int{110, 389, 5432, 3306}
	for i, port := range ports {
		table.WriteString(procLine(i, fmt.Sprintf("0100007F:%04X", port), string(procStateTCPListen), 1000, uint64(800+i)))
	}
	if err := os.WriteFile(procRoot+"/net/tcp", []byte(table.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	addresses := map[int]string{110: pop3Address, 389: ldapAddress, 5432: pgsqlAddress, 3306: mysqlAddress}
	dialer := &redirectDialer{route: func(address string) string {
		_, rawPort, err := net.SplitHostPort(address)
		if err != nil {
			return ""
		}
		port, err := strconv.Atoi(rawPort)
		if err != nil {
			return ""
		}
		return addresses[port]
	}}
	result := Local(context.Background(), Options{
		Privilege:  fakePrivilege{euid: 1000, proc: procRoot},
		Files:      &prefixAccess{base: fixtureRoot},
		LocalAddrs: noLocalAddrs,
		Sniffer:    &Sniffer{Dialer: dialer, Clock: &fakeClock{now: time.Unix(1000, 0)}, Wait: testWait},
		SniffAll:   true,
		Tools:      catalog.Default.Tools,
		Schemes:    b2TestSchemes(),
		Hostname:   "database.invalid",
	})
	wantCandidates := []string{
		TargetID(catalog.SchemePOP3, "database.invalid", 110),
		TargetID(catalog.SchemeLDAP, "database.invalid", 389),
		TargetID(catalog.SchemePGSQL, "database.invalid", 5432),
		TargetID(catalog.SchemeMySQL, "database.invalid", 3306),
	}
	sort.Strings(wantCandidates)
	if got := candidateIDs(result.Candidates); fmt.Sprint(got) != fmt.Sprint(wantCandidates) {
		t.Fatalf("B2 candidates = %v; want %v", got, wantCandidates)
	}
	identified := map[int]report.SocketIdentified{}
	for _, socket := range result.Inventory.Sockets {
		identified[socket.Port] = socket.Identified
	}
	for port, want := range map[int]report.SocketIdentified{
		110: report.IdentifiedPOP3, 389: report.IdentifiedLDAP, 5432: report.IdentifiedPostgreSQL, 3306: report.IdentifiedMySQL,
	} {
		if identified[port] != want {
			t.Errorf("port %d identified %q; want %q", port, identified[port], want)
		}
		if dialer.dialed(net.JoinHostPort("127.0.0.1", strconv.Itoa(port))) != 1 {
			t.Errorf("port %d dial count = %d; want one injected ephemeral fake", port, dialer.dialed(net.JoinHostPort("127.0.0.1", strconv.Itoa(port))))
		}
	}
	if request := <-ldapRequests; string(request) != ldap.StartTLSRequestWire {
		t.Fatalf("LDAP sniff request = % x", request)
	}
	if err := <-ldapAfterReply; !errors.Is(err, io.EOF) {
		t.Fatalf("LDAP client sent data after successful response: %v", err)
	}
	if request := <-pgsqlRequests; string(request) != pgwire.SSLRequestWire {
		t.Fatalf("PostgreSQL sniff request = % x", request)
	}
	if err := <-pgsqlAfterReply; !errors.Is(err, io.EOF) {
		t.Fatalf("PostgreSQL client sent a StartupMessage after N: %v", err)
	}
	if err := <-mysqlAfterGreeting; !errors.Is(err, io.EOF) {
		t.Fatalf("MySQL passive sniffer sent a client packet: %v", err)
	}
}

func TestPostgreSQLDefaultOnAndMySQLRemainsOptIn(t *testing.T) {
	skipBigEndian(t)
	pgRequests := make(chan []byte, 1)
	pgAddress := fakeServer(t, func(_ int, connection net.Conn) {
		_ = connection.SetDeadline(time.Now().Add(time.Second))
		request := make([]byte, len(pgwire.SSLRequestWire))
		_, _ = io.ReadFull(connection, request)
		pgRequests <- request
		_, _ = connection.Write([]byte(string(pgwire.SSLResponseRefused)))
		var extra [1]byte
		_, _ = connection.Read(extra[:])
	})
	mysqlAddress := fakeServer(t, func(_ int, connection net.Conn) {
		_, _ = connection.Write(discoveryMySQLGreeting())
		var extra [1]byte
		_, _ = connection.Read(extra[:])
	})
	procRoot := t.TempDir()
	if err := os.MkdirAll(procRoot+"/net", 0o755); err != nil {
		t.Fatal(err)
	}
	table := procHeader + procLine(0, "0100007F:1538", string(procStateTCPListen), 1000, 901) + procLine(1, "0100007F:0CEA", string(procStateTCPListen), 1000, 902)
	if err := os.WriteFile(procRoot+"/net/tcp", []byte(table), 0o644); err != nil {
		t.Fatal(err)
	}
	dialer := &redirectDialer{route: func(address string) string {
		if address == net.JoinHostPort("127.0.0.1", strconv.Itoa(5432)) {
			return pgAddress
		}
		if address == net.JoinHostPort("127.0.0.1", strconv.Itoa(3306)) {
			return mysqlAddress
		}
		return ""
	}}
	result := Local(context.Background(), Options{
		Privilege:  fakePrivilege{euid: 1000, proc: procRoot},
		Files:      &prefixAccess{base: fixture(t)},
		LocalAddrs: noLocalAddrs,
		Sniffer:    &Sniffer{Dialer: dialer, Clock: &fakeClock{now: time.Unix(2000, 0)}, Wait: testWait},
		Tools:      catalog.Default.Tools,
		Schemes:    map[catalog.Scheme]bool{catalog.SchemePGSQL: true, catalog.SchemeMySQL: true},
		Hostname:   "database.invalid",
	})
	want := []string{TargetID(catalog.SchemePGSQL, "database.invalid", 5432)}
	if got := candidateIDs(result.Candidates); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("database candidates = %v; want PostgreSQL only", got)
	}
	if dialer.dialed("127.0.0.1:5432") != 1 || dialer.dialed("127.0.0.1:3306") != 1 {
		t.Fatalf("database dial counts: PostgreSQL=%d MySQL=%d", dialer.dialed("127.0.0.1:5432"), dialer.dialed("127.0.0.1:3306"))
	}
	if request := <-pgRequests; string(request) != pgwire.SSLRequestWire {
		t.Fatalf("PostgreSQL prelude = % x", request)
	}
	for _, socket := range result.Inventory.Sockets {
		if socket.Port == 3306 && socket.Identified != report.IdentifiedMySQL {
			t.Fatalf("default MySQL identification = %q; want passive identification", socket.Identified)
		}
	}
	if len(result.Candidates) != 1 || result.Candidates[0].Scheme != catalog.SchemePGSQL {
		t.Fatalf("default database candidates = %+v; MySQL grading must remain opt-in", result.Candidates)
	}
}

func b2TestSchemes() map[catalog.Scheme]bool {
	return map[catalog.Scheme]bool{
		catalog.SchemePOP3: true, catalog.SchemeLDAP: true,
		catalog.SchemePGSQL: true, catalog.SchemeMySQL: true,
	}
}

func discoveryLDAPResponse(result ldap.ResultCode) []byte {
	return []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, byte(result), 0x04, 0x00, 0x04, 0x00}
}

func discoveryMySQLGreeting() []byte {
	payload := []byte{mysql.HandshakeV10}
	payload = append(payload, []byte("8.4-test")...)
	payload = append(payload, 0, 1, 2, 3, 4, 1, 2, 3, 4, 5, 6, 7, 8, 0)
	flags := mysql.ClientSSL | mysql.ClientProtocol41
	payload = append(payload, byte(flags), byte(flags>>8), 33, 0, 0, byte(flags>>16), byte(flags>>24), 21)
	payload = append(payload, make([]byte, 10)...)
	return append([]byte{byte(len(payload)), byte(len(payload) >> 8), 0, mysql.GreetingSequence}, payload...)
}

func postgresqlSniffServer(t *testing.T) string {
	return fakeServer(t, func(_ int, connection net.Conn) {
		request := make([]byte, len(pgwire.SSLRequestWire))
		if _, err := io.ReadFull(connection, request); err != nil {
			return
		}
		_, _ = connection.Write([]byte(string(pgwire.SSLResponseRefused)))
		var extra [1]byte
		_, _ = connection.Read(extra[:])
	})
}

func TestLocalSniffAllNeverLiftsCaddyAdmin(t *testing.T) {
	d := &redirectDialer{route: func(string) string { return "" }}
	udpAdmin := loopback(2019)
	udpAdmin.Proto = report.SocketUDP
	opt := Options{
		Privilege:  fakePrivilege{euid: 1000},
		LocalAddrs: noLocalAddrs,
		Files:      &prefixAccess{base: fixture(t)},
		Sockets: func(string) ([]RawSocket, []report.Unchecked, error) {
			return []RawSocket{loopback(2019), udpAdmin, loopback(5432)}, nil, nil
		},
		Sniffer:  &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait},
		SniffAll: true,
		Schemes:  testSchemes(),
	}
	res := Local(context.Background(), opt)
	if d.dialed("127.0.0.1:2019") != 0 || d.dialed("127.0.0.1:5432") != 1 {
		t.Fatalf("dialed %v", d.asked)
	}
	if len(res.Candidates) != 0 {
		t.Fatalf("candidates %v", res.Candidates)
	}
	for _, socket := range res.Inventory.Sockets {
		if socket.Proto == report.SocketUDP && socket.Port == CaddyAdminPort && socket.Identified != report.IdentifiedExcluded {
			t.Fatalf("UDP Caddy admin identification = %s", socket.Identified)
		}
	}
}

func manySockets(n, first int) []RawSocket {
	out := make([]RawSocket, n)
	for i := range out {
		out[i] = loopback(first + i)
	}
	return out
}

func TestLocalTargetCap(t *testing.T) {
	ssh := sshFake(t)
	for _, tc := range []struct{ max, want int }{{0, 256}, {400, 300}} {
		d := &redirectDialer{route: func(string) string { return ssh }}
		res := Local(context.Background(), Options{
			Privilege:  fakePrivilege{euid: 1000},
			LocalAddrs: noLocalAddrs,
			Files:      &prefixAccess{base: fixture(t)},
			Sockets:    func(string) ([]RawSocket, []report.Unchecked, error) { return manySockets(300, 20000), nil, nil },
			Sniffer:    &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait},
			Schemes:    testSchemes(),
			MaxTargets: tc.max,
			Hostname:   "testhost",
		})
		if len(res.Candidates) != tc.want {
			t.Fatalf("max %d: %d candidates", tc.max, len(res.Candidates))
		}
		capped := false
		for _, u := range res.Unchecked {
			capped = capped || (u.Reason == report.UncheckedTruncated && u.Detail == "omitted 44; raise --max-targets")
		}
		if capped != (tc.want == 256) {
			t.Fatalf("max %d: truncated entry present=%v %v", tc.max, capped, uncheckedSet(res.Unchecked))
		}
	}
}

func TestLocalUncheckedOverflowMarker(t *testing.T) {
	garbage := garbageFake(t)
	d := &redirectDialer{route: func(string) string { return garbage }}
	res := Local(context.Background(), Options{
		Privilege:  fakePrivilege{euid: 1000},
		LocalAddrs: noLocalAddrs,
		Files:      &prefixAccess{base: fixture(t)},
		Sockets:    func(string) ([]RawSocket, []report.Unchecked, error) { return manySockets(600, 30000), nil, nil },
		Sniffer:    &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait},
		Schemes:    testSchemes(),
	})
	last := res.Unchecked[len(res.Unchecked)-1]
	if len(res.Inventory.Sockets) != 500 || len(res.Unchecked) != MaxUnchecked || last.Kind != report.UncheckedKindUnchecked || last.Detail != "omitted 2" {
		t.Fatalf("sockets=%d unchecked=%d last=%+v first=%+v", len(res.Inventory.Sockets), len(res.Unchecked), last, res.Unchecked[0])
	}
	if res.Unchecked[0].Detail != "omitted 100" || res.Unchecked[0].Kind != report.UncheckedKindSocket {
		t.Fatalf("socket cap entry %+v", res.Unchecked[0])
	}
}

func TestLocalSANNamesCapped(t *testing.T) {
	var sans []string
	for i := 0; i < 30; i++ {
		sans = append(sans, fmt.Sprintf("s%02d.example.org", i))
	}
	tlsAddr := tlsFake(t, sans...)
	port := portOf(t, tlsAddr)
	d := &redirectDialer{route: func(a string) string { return a }}
	res := Local(context.Background(), Options{
		Privilege:  fakePrivilege{euid: 1000},
		LocalAddrs: noLocalAddrs,
		Files:      &prefixAccess{base: fixture(t)},
		Sockets:    func(string) ([]RawSocket, []report.Unchecked, error) { return []RawSocket{loopback(port)}, nil, nil },
		Sniffer:    &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait},
		Schemes:    testSchemes(),
	})
	if len(res.Candidates) != 20 || res.Candidates[0].ID != TargetID(catalog.SchemeTLS, "s00.example.org", port) {
		t.Fatalf("candidates %d %v", len(res.Candidates), candidateIDs(res.Candidates))
	}
	want := fmt.Sprintf("name|tcp 127.0.0.1:%d|truncated|omitted 10", port)
	if got := uncheckedSet(res.Unchecked); len(got) == 0 || !strings.Contains(strings.Join(got, "\n"), want) {
		t.Fatalf("unchecked %v", got)
	}
	if res.Inventory.Names.Count != 30 || fmt.Sprint(res.Inventory.Names.Sources) != "[certificate-sans]" {
		t.Fatalf("names %+v", res.Inventory.Names)
	}
}

func TestLocalTLSWithoutNameAndOversizeConfig(t *testing.T) {
	tlsAddr := fakeServer(t, func(_ int, c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 5)
		if _, err := io.ReadFull(c, buf); err == nil {
			_, _ = c.Write([]byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, alertUnrecognizedName})
		}
	})
	port := portOf(t, tlsAddr)
	base := fixture(t)
	writeFile(t, base+"/etc/caddy/Caddyfile", strings.Repeat("# filler\n", (2<<20)/9), 0o644)
	d := &redirectDialer{route: func(a string) string { return a }}
	res := Local(context.Background(), Options{
		Privilege:  fakePrivilege{euid: 1000},
		LocalAddrs: noLocalAddrs,
		Files:      &prefixAccess{base: base},
		Sockets:    func(string) ([]RawSocket, []report.Unchecked, error) { return []RawSocket{loopback(port)}, nil, nil },
		Sniffer:    &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait},
		Schemes:    testSchemes(),
	})
	want := fmt.Sprintf("socket|tcp 127.0.0.1:%d|tls_name_unknown|server requires SNI; pass --name", port)
	if got := strings.Join(uncheckedSet(res.Unchecked), "\n"); !strings.Contains(got, want) {
		t.Fatalf("unchecked %s", got)
	}
	if len(res.Notices) != 1 || res.Notices[0] != "/etc/caddy/Caddyfile: parse_error: larger than 1 MiB" {
		t.Fatalf("notices %q", res.Notices)
	}
}

func TestLocalPermissionDeniedConfig(t *testing.T) {
	skipIfRoot(t)
	base := fixture(t)
	writeFile(t, base+"/etc/postfix/main.cf", "myhostname = mail.example.org\n", 0)
	opt := Options{
		Privilege:  fakePrivilege{euid: 1000},
		LocalAddrs: noLocalAddrs,
		Files:      &prefixAccess{base: base},
		Sockets:    func(string) ([]RawSocket, []report.Unchecked, error) { return nil, nil, nil },
		Schemes:    testSchemes(),
	}
	res := Local(context.Background(), opt)
	want := "file|/etc/postfix/main.cf|root_required|" + base + "/etc/postfix/main.cf: " + RootRequiredHint
	if got := strings.Join(uncheckedSet(res.Unchecked), "\n"); !strings.Contains(got, want) {
		t.Fatalf("unchecked %s", got)
	}
	opt.Privilege = fakePrivilege{euid: 0, proc: t.TempDir()}
	res = Local(context.Background(), opt)
	if got := strings.Join(uncheckedSet(res.Unchecked), "\n"); strings.Contains(got, string(report.UncheckedRootRequired)) {
		t.Fatalf("root run reported root_required: %s", got)
	}
	if len(res.Notices) != 1 || !strings.Contains(res.Notices[0], string(codes.CodePermissionDenied)) {
		t.Fatalf("notices %q", res.Notices)
	}
}

func TestLocalRootProcessMapAndNamespaces(t *testing.T) {
	skipBigEndian(t)
	ssh := sshFake(t)
	proc := procFixture(t,
		procHeader+procLine(0, "00000000:0016", string(procStateTCPListen), 0, 111),
		procHeader+procLine(0, "070200C0:0050", string(procStateTCPListen), 33, 222)+procLine(1, "0100007F:1F90", string(procStateTCPListen), 0, 223))
	base := fixture(t)
	writeFile(t, base+"/etc/wireguard/wg0.conf", "[Interface]\n", 0o600)
	fa := &prefixAccess{base: base}
	d := &redirectDialer{route: func(a string) string {
		if a == "127.0.0.1:22" {
			return ssh
		}
		return ""
	}}
	res := Local(context.Background(), Options{
		Privilege:  fakePrivilege{euid: 0, proc: proc},
		LocalAddrs: noLocalAddrs,
		Files:      fa,
		Sniffer:    &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait},
		Tools:      []catalog.Tool{wireguardRootOnlyTool},
		Schemes:    testSchemes(),
		Hostname:   "testhost",
	})
	if res.Privilege != report.PrivilegeRoot {
		t.Fatalf("privilege %s", res.Privilege)
	}
	socks := res.Inventory.Sockets
	if len(socks) != 3 || socks[0].Process == nil || *socks[0].Process != "sshd" || socks[0].Identified != report.IdentifiedSSH {
		t.Fatalf("host socket %+v", socks[0])
	}
	if socks[1].NetNS != otherNetNS || socks[1].Bind != "192.0.2.7" || socks[1].Process == nil || socks[2].Bind != "127.0.0.1" {
		t.Fatalf("namespace sockets %+v %+v", socks[1], socks[2])
	}
	if d.dialed("192.0.2.7:80") != 0 || d.dialed("127.0.0.1:8080") != 0 || len(d.asked) != 1 {
		t.Fatalf("dialed %v", d.asked)
	}
	got := strings.Join(uncheckedSet(res.Unchecked), "\n")
	for _, want := range []string{
		"socket|tcp 192.0.2.7:80|unreachable|bound in network namespace " + otherNetNS + "; not probed from the host namespace",
		"socket|tcp 127.0.0.1:8080|unreachable|bound in network namespace " + otherNetNS + "; not probed from the host namespace",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("unchecked %s\nwant %s", got, want)
		}
	}
	if !fa.touched("/etc/wireguard") {
		t.Fatal("root run did not attempt the RootOnly glob")
	}
	examined := fmt.Sprint(res.Coverage.SourcesExamined)
	if !strings.Contains(examined, string(catalog.SourceProcessMap)) || !strings.Contains(examined, string(catalog.SourceNetNS)) || !strings.Contains(examined, string(catalog.SourceWireGuardConfig)) {
		t.Fatalf("examined %s", examined)
	}
	if len(res.Inventory.Files) != 1 || !res.Inventory.Files[0].Readable || res.Inventory.Files[0].Path != "/etc/wireguard/wg0.conf" {
		t.Fatalf("files %+v", res.Inventory.Files)
	}
}

func TestLocalDialsOnlyAssignedAddresses(t *testing.T) {
	ssh := sshFake(t)
	port := portOf(t, ssh)
	assigned := netip.MustParseAddr("192.0.2.5")
	freebind := netip.MustParseAddr("203.0.113.9")
	d := &redirectDialer{route: func(a string) string {
		if a == netip.AddrPortFrom(assigned, uint16(port)).String() || a == netip.AddrPortFrom(freebind, 443).String() {
			return ssh
		}
		return ""
	}}
	sockets := []RawSocket{
		{Proto: report.SocketTCP, Addr: freebind, Port: 443, NetNS: string(NetNSHost)},
		{Proto: report.SocketTCP, Addr: assigned, Port: port, NetNS: string(NetNSHost)},
		{Proto: report.SocketTCP, Addr: netip.MustParseAddr("::ffff:198.51.100.4"), Port: 8443, NetNS: string(NetNSHost)},
	}
	res := Local(context.Background(), Options{
		Privilege:  fakePrivilege{euid: 1000},
		Files:      &prefixAccess{base: fixture(t)},
		Sockets:    func(string) ([]RawSocket, []report.Unchecked, error) { return sockets, nil, nil },
		LocalAddrs: func() ([]netip.Addr, error) { return []netip.Addr{assigned, netip.IPv6Loopback()}, nil },
		Sniffer:    &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait},
		Schemes:    testSchemes(),
		Hostname:   "testhost",
	})
	if d.dialed("203.0.113.9:443") != 0 || d.dialed("[::ffff:198.51.100.4]:8443") != 0 || len(d.asked) != 1 {
		t.Fatalf("dialed %v", d.asked)
	}
	got := strings.Join(uncheckedSet(res.Unchecked), "\n")
	for _, want := range []string{
		"socket|tcp 203.0.113.9:443|unreachable|bound address is not assigned to this host; not probed",
		"socket|tcp [::ffff:198.51.100.4]:8443|unreachable|bound address is not assigned to this host; not probed",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("unchecked %s\nwant %s", got, want)
		}
	}
	if len(res.Candidates) != 1 || res.Candidates[0].Dial != netip.AddrPortFrom(assigned, uint16(port)).String() {
		t.Fatalf("candidates %+v", res.Candidates)
	}
}

func TestParseNameFlag(t *testing.T) {
	n, err := ParseNameFlag("Example.org:8443")
	if err != nil || n.Name != "example.org" || n.Port != 8443 || n.Source != report.NameSourceFlag {
		t.Fatalf("%+v %v", n, err)
	}
	n, err = ParseNameFlag("example.org")
	if err != nil || n.Port != 443 {
		t.Fatalf("%+v %v", n, err)
	}
	for _, bad := range []string{"bad name", "example.org:0", "example.org:2019", "*.example.org", "192.0.2.1"} {
		if _, err := ParseNameFlag(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func remoteScan(addr netip.Addr, label string, hostNames []string, ports ...NmapPort) *NmapScan {
	return &NmapScan{Hosts: []NmapHost{{Addr: addr, Label: label, Names: hostNames, Ports: ports}}}
}

func TestRemoteIdentifiesWithOwnSniff(t *testing.T) {
	ssh := sshFake(t)
	tlsAddr := tlsFake(t, "example.org")
	pgsqlAddress := postgresqlSniffServer(t)
	mysqlClientData := make(chan error, 2)
	mysqlAddress := fakeServer(t, func(_ int, connection net.Conn) {
		_, _ = connection.Write(discoveryMySQLGreeting())
		var extra [1]byte
		_, err := connection.Read(extra[:])
		mysqlClientData <- err
	})
	pSSH, pTLS := portOf(t, ssh), portOf(t, tlsAddr)
	remote := netip.MustParseAddr("192.0.2.10")
	scan := remoteScan(remote, "www.example.org", []string{"www.example.org"},
		NmapPort{Port: pSSH, Hint: "nmap: ssh"}, NmapPort{Port: pTLS, Hint: "nmap: http"},
		NmapPort{Port: 2019, Hint: "nmap: http"}, NmapPort{Port: 5432, Hint: string(catalog.PortHintPostgreSQL)}, NmapPort{Port: 3306, Hint: string(catalog.PortHintMySQL)})
	for _, sniffAll := range []bool{false, true} {
		d := &redirectDialer{route: func(a string) string {
			switch a {
			case netip.AddrPortFrom(remote, uint16(pSSH)).String():
				return ssh
			case netip.AddrPortFrom(remote, uint16(pTLS)).String():
				return tlsAddr
			case netip.AddrPortFrom(remote, 5432).String():
				return pgsqlAddress
			case netip.AddrPortFrom(remote, 3306).String():
				return mysqlAddress
			}
			return ""
		}}
		interval, raised := RemoteInterval(0)
		res := Remote(context.Background(), scan, Options{
			NewSniffer: func() *Sniffer {
				return &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait, Interval: interval}
			},
			SniffAll: sniffAll,
			Schemes:  testSchemes(),
		})
		if !raised || interval != time.Second {
			t.Fatalf("interval %v raised %v", interval, raised)
		}
		want := []string{TargetID(catalog.SchemeSSH, "www.example.org", pSSH), TargetID(catalog.SchemeTLS, "www.example.org", pTLS)}
		if got := candidateIDs(res.Candidates); fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("candidates %v", got)
		}
		for _, c := range res.Candidates {
			if c.Source != report.TargetSourceNmap || *c.Host != "www.example.org" || !strings.HasPrefix(c.Dial, "192.0.2.10:") {
				t.Fatalf("candidate %+v", c)
			}
		}
		if d.dialed("192.0.2.10:2019") != 0 {
			t.Fatal("dialed 2019")
		}
		if got := d.dialed("192.0.2.10:5432"); got != 1 {
			t.Fatalf("sniffAll=%v: dialed 5432 %d times; want default-on", sniffAll, got)
		}
		if got := d.dialed("192.0.2.10:3306"); got != 1 {
			t.Fatalf("sniffAll=%v: MySQL passive identification dial count %d", sniffAll, got)
		}
		if err := <-mysqlClientData; !errors.Is(err, io.EOF) {
			t.Fatalf("MySQL discovery sent a client packet: %v", err)
		}
		if res.Inventory != nil || fmt.Sprint(res.Coverage.SourcesExamined) != "[nmap-xml sniff-tcp certificate-sans]" || len(res.Coverage.SourcesSkipped) != len(localSources) {
			t.Fatalf("coverage %+v", res.Coverage)
		}
		for _, s := range res.Coverage.SourcesSkipped {
			if s.Reason != catalog.CoverageDisabledByFlag {
				t.Fatalf("skipped %+v", s)
			}
		}
	}
}

func TestRemotePortlessNameAttachesTo443Only(t *testing.T) {
	flag443, err := ParseNameFlag("flag.example.org")
	if err != nil {
		t.Fatal(err)
	}
	flag8443, err := ParseNameFlag("alt.example.org:8443")
	if err != nil {
		t.Fatal(err)
	}
	h := NmapHost{Names: []string{"www.example.org"}}
	flags := []names.Name{flag443, flag8443}
	for port, want := range map[int]string{
		443:  "[www.example.org flag.example.org]",
		8443: "[www.example.org alt.example.org]",
		9443: "[www.example.org]",
	} {
		if got := fmt.Sprint(newHostNames(h, flags).forPort(port)); got != want {
			t.Errorf("port %d: %s; want %s", port, got, want)
		}
	}
}

func TestRemoteIntervalFloorWithFakeClock(t *testing.T) {
	ssh := sshFake(t)
	clock := &fakeClock{now: time.Unix(5000, 0)}
	interval, _ := RemoteInterval(250 * time.Millisecond)
	d := &redirectDialer{route: func(string) string { return ssh }}
	scan := remoteScan(netip.MustParseAddr("192.0.2.20"), "192.0.2.20", nil, NmapPort{Port: 22}, NmapPort{Port: 2222}, NmapPort{Port: 22022})
	res := Remote(context.Background(), scan, Options{
		NewSniffer: func() *Sniffer { return &Sniffer{Dialer: d, Clock: clock, Wait: testWait, Interval: interval} },
		Workers:    1,
		Schemes:    testSchemes(),
	})
	if len(res.Candidates) != 3 || len(clock.sleeps) != 2 {
		t.Fatalf("candidates %d sleeps %v", len(res.Candidates), clock.sleeps)
	}
	for _, s := range clock.sleeps {
		if s < time.Second {
			t.Fatalf("remote interval %v below the 1 s floor", s)
		}
	}
	if v, raised := RemoteInterval(2 * time.Second); raised || v != 2*time.Second {
		t.Fatal("interval above the floor changed")
	}
}

func TestRemoteTargetCap(t *testing.T) {
	ssh := sshFake(t)
	var ports []NmapPort
	for i := 0; i < 300; i++ {
		ports = append(ports, NmapPort{Port: 40000 + i})
	}
	scan := remoteScan(netip.MustParseAddr("192.0.2.30"), "192.0.2.30", nil, ports...)
	for _, tc := range []struct{ max, want int }{{0, 256}, {400, 300}} {
		d := &redirectDialer{route: func(string) string { return ssh }}
		res := Remote(context.Background(), scan, Options{
			NewSniffer: func() *Sniffer {
				return &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait, Interval: time.Second}
			},
			MaxTargets: tc.max,
			Schemes:    testSchemes(),
		})
		if len(res.Candidates) != tc.want {
			t.Fatalf("max %d: %d candidates", tc.max, len(res.Candidates))
		}
	}
}

func TestOversizeConfigIsRecordedInCoverage(t *testing.T) {
	base := fixture(t)
	big := strings.Repeat("#", MaxConfigFileBytes+1)
	writeFile(t, base+"/etc/caddy/Caddyfile", big, 0o644)
	writeFile(t, base+"/etc/nginx/nginx.conf", big, 0o644)
	writeFile(t, base+"/etc/nginx/conf.d/site.conf", "server_name ok.example.org;\n", 0o644)
	writeFile(t, base+"/etc/postfix/main.cf", strings.Repeat("#", MaxConfigFileBytes), 0o644)
	res := Local(context.Background(), Options{
		Privilege:  fakePrivilege{euid: 1000},
		LocalAddrs: noLocalAddrs,
		Files:      &prefixAccess{base: base},
		Sockets:    func(string) ([]RawSocket, []report.Unchecked, error) { return nil, nil, nil },
		Schemes:    testSchemes(),
	})
	var skipped []string
	for _, s := range res.Coverage.SourcesSkipped {
		skipped = append(skipped, string(s.Source)+"="+string(s.Reason))
	}
	got := strings.Join(skipped, " ")
	for _, want := range []string{
		string(catalog.SourceCaddyfile) + "=" + string(catalog.CoverageParseError),
		string(catalog.SourceNginx) + "=" + string(catalog.CoverageParseError),
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("skipped %s; want %s", got, want)
		}
	}
	if strings.Contains(got, string(catalog.SourceCaddyfile)+"="+string(catalog.CoverageNotPresent)) || strings.Contains(got, string(catalog.SourcePostfix)+"=") {
		t.Fatalf("skipped %s", got)
	}
	examined := fmt.Sprint(res.Coverage.SourcesExamined)
	if !strings.Contains(examined, string(catalog.SourceNginx)) || !strings.Contains(examined, string(catalog.SourcePostfix)) {
		t.Fatalf("examined %s", examined)
	}
	if len(res.Notices) != 2 {
		t.Fatalf("notices %q", res.Notices)
	}
}

func TestOmittedCaddyImportsAreReported(t *testing.T) {
	base := fixture(t)
	writeFile(t, base+"/etc/caddy/Caddyfile", strings.Repeat("import /etc/caddy/none/*.caddy\n", 40), 0o644)
	res := Local(context.Background(), Options{
		Privilege:  fakePrivilege{euid: 1000},
		LocalAddrs: noLocalAddrs,
		Files:      &prefixAccess{base: base},
		Sockets:    func(string) ([]RawSocket, []report.Unchecked, error) { return nil, nil, nil },
		Schemes:    testSchemes(),
	})
	if got := strings.Join(uncheckedSet(res.Unchecked), "\n"); !strings.Contains(got, "file|/etc/caddy/Caddyfile|truncated|omitted 8 import directives") {
		t.Fatalf("unchecked %s", got)
	}
}

func TestNameSetDedupAndCap(t *testing.T) {
	ns := newNameSet(20)
	start := time.Now()
	for round := 0; round < 2; round++ {
		for i := 0; i < 50000; i++ {
			ns.add(names.Name{Name: fmt.Sprintf("n%05d.example.org", i), Port: 443, Source: report.NameSourceNginx})
		}
	}
	ns.add(names.Name{Name: "n00000.example.org", Port: 8443, Source: report.NameSourceFlag})
	if len(ns.byPort[443]) != 20 || ns.omitted[443] != 49980 || len(ns.byPort[8443]) != 1 || ns.omitted[8443] != 0 {
		t.Fatalf("kept=%d omitted=%d", len(ns.byPort[443]), ns.omitted[443])
	}
	inv := ns.inventory()
	if inv.Count != 50000 || fmt.Sprint(inv.Sources) != "[flag nginx]" {
		t.Fatalf("inventory %+v", inv)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("100000 adds took %v", elapsed)
	}
}

func TestLocalSkipsLinkLocalBinds(t *testing.T) {
	v4 := netip.MustParseAddr("169.254.10.20")
	v6 := netip.MustParseAddr("fe80::1")
	d := &redirectDialer{route: func(string) string { return "" }}
	res := Local(context.Background(), Options{
		Privilege: fakePrivilege{euid: 1000},
		Files:     &prefixAccess{base: fixture(t)},
		Sockets: func(string) ([]RawSocket, []report.Unchecked, error) {
			return []RawSocket{
				{Proto: report.SocketTCP, Addr: v4, Port: 443, NetNS: string(NetNSHost)},
				{Proto: report.SocketTCP, Addr: v6, Port: 22, NetNS: string(NetNSHost)},
			}, nil, nil
		},
		LocalAddrs: func() ([]netip.Addr, error) { return []netip.Addr{v4, v6}, nil },
		Sniffer:    &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait},
		Schemes:    testSchemes(),
	})
	if len(d.asked) != 0 {
		t.Fatalf("dialed %v", d.asked)
	}
	got := strings.Join(uncheckedSet(res.Unchecked), "\n")
	for _, want := range []string{
		"socket|tcp 169.254.10.20:443|unreachable|link-local address; not probed",
		"socket|tcp [fe80::1]:22|unreachable|link-local address; not probed",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("unchecked %s\nwant %s", got, want)
		}
	}
}

func TestLocalInterfaceAddrsFailureDegrades(t *testing.T) {
	ssh := sshFake(t)
	port := portOf(t, ssh)
	assigned := netip.MustParseAddr("192.0.2.5")
	d := &redirectDialer{route: func(a string) string {
		if a == "127.0.0.1:"+strconv.Itoa(port) || a == netip.AddrPortFrom(assigned, 22).String() {
			return ssh
		}
		return ""
	}}
	res := Local(context.Background(), Options{
		Privilege: fakePrivilege{euid: 1000},
		Files:     &prefixAccess{base: fixture(t)},
		Sockets: func(string) ([]RawSocket, []report.Unchecked, error) {
			return []RawSocket{loopback(port), {Proto: report.SocketTCP, Addr: assigned, Port: 22, NetNS: string(NetNSHost)}}, nil, nil
		},
		LocalAddrs: func() ([]netip.Addr, error) {
			return nil, errors.New("route ip+net: netlinkrib: operation not permitted")
		},
		Sniffer:  &Sniffer{Dialer: d, Clock: &fakeClock{}, Wait: testWait},
		Schemes:  testSchemes(),
		Hostname: "testhost",
	})
	if d.dialed(netip.AddrPortFrom(assigned, 22).String()) != 0 || d.dialed("127.0.0.1:"+strconv.Itoa(port)) != 1 {
		t.Fatalf("dialed %v", d.asked)
	}
	if len(res.Candidates) != 1 || res.Candidates[0].ID != TargetID(catalog.SchemeSSH, "testhost", port) {
		t.Fatalf("candidates %+v", res.Candidates)
	}
	if got := strings.Join(uncheckedSet(res.Unchecked), "\n"); !strings.Contains(got, "socket|tcp 192.0.2.5:22|unreachable|interface addresses unavailable; not probed") {
		t.Fatalf("unchecked %s", got)
	}
	if len(res.Notices) != 1 || !strings.Contains(res.Notices[0], "interface addresses unavailable") || !strings.Contains(res.Notices[0], "operation not permitted") {
		t.Fatalf("notices %q", res.Notices)
	}
}
