// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/pgwire"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type testPrivilege struct{ euid int }

func (p testPrivilege) EUID() int        { return p.euid }
func (p testPrivilege) ProcRoot() string { return "/nonexistent-proc" }

// fixtureFiles runs the real walk on a fixture tree mounted under base.
type fixtureFiles struct{ base string }

func (f fixtureFiles) roots(roots []string) []string {
	out := make([]string, len(roots))
	for i, r := range roots {
		out[i] = f.base + r
	}
	return out
}

func (f fixtureFiles) Open(p string, roots []string) (*os.File, string, discover.Reason, error) {
	file, resolved, reason, err := discover.OpenUnderRoots(f.base+p, f.roots(roots))
	return file, strings.TrimPrefix(resolved, f.base), reason, err
}

func (f fixtureFiles) Glob(pattern string, roots []string) discover.GlobResult {
	res := discover.Glob(f.base+pattern, f.roots(roots))
	for i, m := range res.Matches {
		res.Matches[i] = strings.TrimPrefix(m, f.base)
	}
	return res
}

type stillClock struct{}

func (stillClock) Now() time.Time                                   { return time.Unix(1765000000, 0) }
func (stillClock) Sleep(ctx context.Context, d time.Duration) error { return nil }

// routeDialer records every address and connects only to routed fakes.
type routeDialer struct {
	mu    sync.Mutex
	asked []string
	route map[string]string
}

func (d *routeDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	d.mu.Lock()
	d.asked = append(d.asked, address)
	d.mu.Unlock()
	to := d.route[address]
	if to == "" {
		return nil, errors.New("refused by test dialer")
	}
	var nd net.Dialer
	return nd.DialContext(ctx, network, to)
}

func (d *routeDialer) count(address string) int {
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

// serveEach accepts connections until the test ends.
func serveEach(t *testing.T, handle func(net.Conn)) string {
	t.Helper()
	l, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				handle(c)
			}()
		}
	}()
	t.Cleanup(func() { _ = l.Close(); <-done; wg.Wait() })
	return l.Addr().String()
}

// sshServer speaks first like sshd, then sends KEXINIT after the client's
// identification line.
func sshServer(t *testing.T, banner string, kex []byte) string {
	return serveEach(t, func(c net.Conn) {
		_, _ = io.WriteString(c, banner+"\r\n")
		if _, err := bufio.NewReader(c).ReadString('\n'); err != nil {
			return
		}
		_, _ = c.Write(kex)
	})
}

func smtpServer(t *testing.T) string {
	return serveEach(t, func(c net.Conn) {
		_, _ = io.WriteString(c, "220 mail.example.org ESMTP\r\n")
		br := bufio.NewReader(c)
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			if strings.HasPrefix(line, "EHLO") {
				_, _ = io.WriteString(c, "250 mail.example.org\r\n")
			}
			if strings.HasPrefix(line, "QUIT") {
				return
			}
		}
	})
}

func tlsServer(t *testing.T, config *tls.Config) string {
	return serveEach(t, func(c net.Conn) { _ = tls.Server(c, config.Clone()).Handshake() })
}

func caddyLikeTLS(t *testing.T) *tls.Config {
	return &tls.Config{Certificates: []tls.Certificate{integrationECDSACert(t)}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256}}
}

func fakeTarget(t targetArg, tool catalog.ToolID) report.Target {
	return report.Target{ID: t.raw, Tool: tool, Address: effectiveAddress(t), Name: t.name, Host: t.host, Source: t.source, Verdict: catalog.Pass, Findings: []report.Finding{}, Observations: report.Observations{}, Errors: []report.Error{}}
}

var auditTool = catalog.Tool{ID: catalog.ToolX509File, Name: "X.509 file", Kind: catalog.KindLocal, Detection: catalog.Detection{
	Scheme: catalog.AuditScheme(catalog.ToolX509File), ConfigFiles: []string{"/etc/ssl/certs/*.pem"}, Roots: []string{"/etc/ssl"},
}}

func withAuditScanner(base map[catalog.Scheme]scannerEntry) (map[catalog.Scheme]scannerEntry, *[]string) {
	var seen []string
	var mu sync.Mutex
	out := map[catalog.Scheme]scannerEntry{}
	for k, v := range base {
		out[k] = v
	}
	out[catalog.AuditScheme(catalog.ToolX509File)] = scannerEntry{fn: func(_ context.Context, t targetArg, _ scanOptions) report.Target {
		mu.Lock()
		seen = append(seen, t.address)
		mu.Unlock()
		return fakeTarget(t, catalog.ToolX509File)
	}}
	return out, &seen
}

func fakeScanners() map[catalog.Scheme]scannerEntry {
	return map[catalog.Scheme]scannerEntry{
		catalog.SchemeTLS: {defaultPort: 443, fn: func(_ context.Context, t targetArg, _ scanOptions) report.Target {
			return fakeTarget(t, catalog.ToolTLS)
		}},
		catalog.SchemeSSH: {defaultPort: 22, fn: func(_ context.Context, t targetArg, _ scanOptions) report.Target {
			return fakeTarget(t, catalog.ToolSSH)
		}},
		catalog.SchemePOP3: {defaultPort: 110, fn: func(_ context.Context, t targetArg, _ scanOptions) report.Target {
			return fakeTarget(t, catalog.ToolPOP3STARTTLS)
		}},
		catalog.SchemeLDAP: {defaultPort: 389, fn: func(_ context.Context, t targetArg, _ scanOptions) report.Target {
			return fakeTarget(t, catalog.ToolLDAPSTARTTLS)
		}},
		catalog.SchemePGSQL: {defaultPort: 5432, fn: func(_ context.Context, t targetArg, _ scanOptions) report.Target {
			return fakeTarget(t, catalog.ToolPGSQLTLS)
		}},
		catalog.SchemeMySQL: {defaultPort: 3306, fn: func(_ context.Context, t targetArg, _ scanOptions) report.Target {
			return fakeTarget(t, catalog.ToolMySQLTLS)
		}},
	}
}

func checkFixture(t *testing.T) string {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for p, content := range map[string]string{
		"/etc/caddy/Caddyfile":   "example.org, www.example.org {\n\treverse_proxy localhost:8080\n}\n*.wild.example.org {\n}\n",
		"/etc/ssl/certs/web.pem": "not parsed by the fake audit\n",
		"/etc/hostname":          "testhost\n",
	} {
		if err := os.MkdirAll(filepath.Dir(base+p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(base+p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return base
}

// noLocalAddrs keeps tests hermetic: no test reaches net.InterfaceAddrs.
func noLocalAddrs() ([]netip.Addr, error) { return nil, nil }

func runDiscoveryCLI(t *testing.T, fn func(string, []string, io.Writer, io.Writer, discoveryDeps) int, args []string, deps discoveryDeps) (int, report.Report, []byte, string) {
	t.Helper()
	if deps.sockets != nil && deps.localAddrs == nil {
		t.Fatal("test deps must inject localAddrs")
	}
	var out, errOut bytes.Buffer
	code := fn(string(ProgramPQCMap), args, &out, &errOut, deps)
	var r report.Report
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatalf("report JSON: %v\n%s\nstderr: %s", err, out.String(), errOut.String())
		}
	}
	return code, r, out.Bytes(), errOut.String()
}

var platformField = regexp.MustCompile(`("platform"\s*:\s*)"[^"]*"`)

func normalizeDiscoveryGolden(data []byte) []byte {
	return platformField.ReplaceAll(data, []byte(`${1}"linux/amd64"`))
}

func goldenDeps(t *testing.T, route map[string]string) discoveryDeps {
	sockets := []discover.RawSocket{
		{Proto: report.SocketTCP, Addr: netip.MustParseAddr("0.0.0.0"), Port: 22, UID: 0, NetNS: string(discover.NetNSHost)},
		{Proto: report.SocketTCP, Addr: netip.MustParseAddr("::"), Port: 22, UID: 0, NetNS: string(discover.NetNSHost)},
		{Proto: report.SocketTCP, Addr: netip.MustParseAddr("127.0.0.1"), Port: 25, UID: 0, NetNS: string(discover.NetNSHost)},
		{Proto: report.SocketTCP, Addr: netip.MustParseAddr("0.0.0.0"), Port: 443, UID: 33, NetNS: string(discover.NetNSHost)},
		{Proto: report.SocketTCP, Addr: netip.MustParseAddr("127.0.0.1"), Port: 2019, UID: 33, NetNS: string(discover.NetNSHost)},
		{Proto: report.SocketTCP, Addr: netip.MustParseAddr("127.0.0.1"), Port: 5432, UID: 70, NetNS: string(discover.NetNSHost)},
		{Proto: report.SocketUDP, Addr: netip.MustParseAddr("0.0.0.0"), Port: 51820, UID: 0, NetNS: string(discover.NetNSHost)},
	}
	base := checkFixture(t)
	if err := os.MkdirAll(base+"/etc/postfix", 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(base+"/etc/postfix/main.cf", bytes.Repeat([]byte("#"), discover.MaxConfigFileBytes+1), 0o644); err != nil {
		t.Fatal(err)
	}
	return discoveryDeps{
		privilege:  testPrivilege{euid: 1000},
		files:      fixtureFiles{base: base},
		sockets:    func(string) ([]discover.RawSocket, []report.Unchecked, error) { return sockets, nil, nil },
		localAddrs: noLocalAddrs,
		dialer:     &routeDialer{route: route},
		clock:      stillClock{},
		hostname:   func() (string, error) { return "testhost", nil },
		scanners:   fakeScanners(),
		tools:      append(append([]catalog.Tool{}, catalog.Default.Tools...), auditTool),
	}
}

// oversizeNotice is the stderr line for the golden fixture's oversize main.cf.
var oversizeNotice = string(ProgramPQCMap) + ": /etc/postfix/main.cf: " + string(codes.CodeParseError) + ": larger than 1 MiB\n"

func localRoute(t *testing.T) map[string]string {
	ssh := sshServer(t, "SSH-2.0-OpenSSH_10.0", makeKEXINIT("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519"))
	return map[string]string{
		"127.0.0.1:22":   ssh,
		"[::1]:22":       ssh,
		"127.0.0.1:25":   smtpServer(t),
		"127.0.0.1:443":  tlsServer(t, caddyLikeTLS(t)),
		"127.0.0.1:5432": postgresqlRefuseServer(t),
	}
}

func postgresqlRefuseServer(t *testing.T) string {
	return serveEach(t, func(connection net.Conn) {
		request := make([]byte, len(pgwire.SSLRequestWire))
		if _, err := io.ReadFull(connection, request); err != nil {
			return
		}
		_, _ = connection.Write([]byte(string(pgwire.SSLResponseRefused)))
		var extra [1]byte
		_, _ = connection.Read(extra[:])
	})
}

func TestDiscoverLocalGolden(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local discovery is Linux-only")
	}
	route := localRoute(t)
	deps := goldenDeps(t, route)
	code, r, output, stderr := runDiscoveryCLI(t, runDiscover, []string{"--" + string(FlagFormat), string(FormatJSON), "--" + string(FlagSniffTimeout) + "=300ms"}, deps)
	if code != 0 || stderr != oversizeNotice {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	if r.Mode != report.ModeDiscover || r.Privilege != report.PrivilegeDefault || len(r.Targets) != 0 || r.Inventory == nil || r.Coverage == nil {
		t.Fatalf("report %+v", r)
	}
	d := deps.dialer.(*routeDialer)
	if d.count("127.0.0.1:2019") != 0 || d.count("127.0.0.1:5432") != 1 {
		t.Fatalf("dialed %v", d.asked)
	}
	writeOrCompareIntegrationGolden(t, "discover-local.json", normalizeDiscoveryGolden(output))
}

func TestCheckLocalGolden(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local discovery is Linux-only")
	}
	deps := goldenDeps(t, localRoute(t))
	registry, audited := withAuditScanner(deps.scanners)
	deps.scanners = registry
	code, r, output, stderr := runDiscoveryCLI(t, runCheck, []string{"--" + string(FlagFormat), string(FormatJSON), "--" + string(FlagSniffTimeout) + "=300ms", "--" + string(FlagTLSName), "www.example.org"}, deps)
	if code != 0 || stderr != oversizeNotice {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	var ids []string
	for _, target := range r.Targets {
		ids = append(ids, target.ID+" "+target.Address+" "+string(target.Source)+" "+*target.Host)
	}
	want := []string{
		"tls://www.example.org:443 127.0.0.1:443 discovery testhost",
		"tls://example.org:443 127.0.0.1:443 discovery testhost",
		"ssh://testhost:22 127.0.0.1:22 discovery testhost",
		"pgsql://testhost:5432 127.0.0.1:5432 discovery testhost",
		"audit://x509-file/etc/ssl/certs/web.pem /etc/ssl/certs/web.pem discovery testhost",
	}
	sort.Strings(ids)
	sort.Strings(want)
	if fmt.Sprint(ids) != fmt.Sprint(want) {
		t.Fatalf("targets\n%s\nwant\n%s", strings.Join(ids, "\n"), strings.Join(want, "\n"))
	}
	if len(*audited) != 1 || (*audited)[0] != "/etc/ssl/certs/web.pem" {
		t.Fatalf("audit scanner saw %v", *audited)
	}
	if r.Mode != report.ModeCheck || r.Summary.Targets != 5 {
		t.Fatalf("mode %s summary %+v", r.Mode, r.Summary)
	}
	writeOrCompareIntegrationGolden(t, "check-local.json", normalizeDiscoveryGolden(output))
}

const nmapFixture = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sT -oX - 192.0.2.10" version="7.992" xmloutputversion="1.05">
<host><status state="up" reason="syn-ack"/><address addr="192.0.2.10" addrtype="ipv4"/>
<hostnames><hostname name="www.example.org" type="user"/><hostname name="host10.example.org" type="PTR"/></hostnames>
<ports>
<port protocol="tcp" portid="22"><state state="open"/><service name="ssh" method="table" conf="3"/></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" product="nginx"/></port>
<port protocol="tcp" portid="2019"><state state="open"/><service name="http"/></port>
<port protocol="tcp" portid="5432"><state state="open"/><service name="postgresql"/></port>
<port protocol="tcp" portid="8080"><state state="open|filtered"/></port>
<port protocol="udp" portid="51820"><state state="open|filtered"/><service name="wireguard"/></port>
</ports></host>
<host><status state="down" reason="no-response"/><address addr="192.0.2.11" addrtype="ipv4"/></host>
</nmaprun>
`

func nmapDeps(t *testing.T, input string) discoveryDeps {
	ssh := sshServer(t, "SSH-2.0-OpenSSH_10.0", makeKEXINIT("mlkem768x25519-sha256", "ssh-ed25519"))
	tlsAddr := tlsServer(t, caddyLikeTLS(t))
	return discoveryDeps{
		privilege: testPrivilege{euid: 1000},
		files:     fixtureFiles{base: "/nonexistent"},
		sockets: func(string) ([]discover.RawSocket, []report.Unchecked, error) {
			t.Fatal("--from-nmap read local sockets")
			return nil, nil, nil
		},
		localAddrs: func() ([]netip.Addr, error) {
			t.Fatal("--from-nmap read interface addresses")
			return nil, nil
		},
		dialer:   &routeDialer{route: map[string]string{"192.0.2.10:22": ssh, "192.0.2.10:443": tlsAddr, "192.0.2.10:5432": postgresqlRefuseServer(t)}},
		clock:    stillClock{},
		stdin:    strings.NewReader(input),
		hostname: func() (string, error) { return "testhost", nil },
		scanners: fakeScanners(),
		tools:    catalog.Default.Tools,
	}
}

func TestCheckFromNmapGolden(t *testing.T) {
	deps := nmapDeps(t, nmapFixture)
	code, r, output, stderr := runDiscoveryCLI(t, runCheck, []string{"--" + string(FlagFormat), string(FormatJSON), "--" + string(FlagSniffTimeout) + "=300ms", "--" + string(FlagFromNmap), "-"}, deps)
	if code != 0 || stderr != "pqcmap: --min-interval raised to 1s for remote hosts\n" {
		t.Fatalf("exit %d stderr %q", code, stderr)
	}
	d := deps.dialer.(*routeDialer)
	if d.count("192.0.2.10:2019") != 0 || d.count("192.0.2.10:5432") != 1 || d.count("192.0.2.10:8080") != 0 {
		t.Fatalf("dialed %v", d.asked)
	}
	var ids []string
	for _, target := range r.Targets {
		ids = append(ids, target.ID+" "+target.Address+" "+string(target.Source)+" "+*target.Host)
	}
	want := "[pgsql://www.example.org:5432 192.0.2.10:5432 nmap www.example.org ssh://www.example.org:22 192.0.2.10:22 nmap www.example.org tls://host10.example.org:443 192.0.2.10:443 nmap www.example.org tls://www.example.org:443 192.0.2.10:443 nmap www.example.org]"
	sort.Strings(ids)
	if fmt.Sprint(ids) != want {
		t.Fatalf("targets %v; unchecked=%+v; dials=%v", ids, r.Unchecked, deps.dialer.(*routeDialer).asked)
	}
	if r.Inventory != nil || r.Coverage == nil || r.Mode != report.ModeCheck {
		t.Fatalf("report %+v", r)
	}
	writeOrCompareIntegrationGolden(t, "check-nmap.json", output)
}

func TestCheckFromNmapInputErrors(t *testing.T) {
	base := strings.TrimSuffix(nmapFixture, "</nmaprun>\n")
	pad := discover.MaxNmapBytes - len(base) - len("<!---->") - len("</nmaprun>\n")
	exact := base + "<!--" + strings.Repeat("p", pad) + "--></nmaprun>\n"
	if len(exact) != discover.MaxNmapBytes {
		t.Fatalf("fixture length %d", len(exact))
	}
	for _, tc := range []struct {
		name, input string
		args        []string
		code        int
		stderr      string
	}{
		{"exactly 16 MiB", exact, nil, 0, ""},
		{"16 MiB plus one byte", exact + " ", nil, 2, "nmap XML larger than 16 MiB"},
		{"not xml", "plain text", nil, 2, "invalid nmap XML"},
		{"hostile element name", "<nmaprun><a\xc2\x9b31m\xe2\x80\xae\xff></a></nmaprun>", nil, 2, "invalid nmap XML: XML syntax error on line 1: invalid XML name: a"},
		{"empty nmaprun", "<nmaprun></nmaprun>", nil, 0, ""},
		{"file argument", "", []string{"--" + string(FlagFromNmap), "scan.xml"}, 2, "pipe the file with --from-nmap -"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			args := []string{"--" + string(FlagFormat), string(FormatJSON), "--" + string(FlagSniffTimeout) + "=300ms"}
			if tc.args != nil {
				args = append(args, tc.args...)
			} else {
				args = append(args, "--"+string(FlagFromNmap), "-")
			}
			code, r, _, stderr := runDiscoveryCLI(t, runCheck, args, nmapDeps(t, tc.input))
			if code != tc.code || (tc.stderr != "" && !strings.Contains(stderr, tc.stderr)) {
				t.Fatalf("exit %d stderr %q", code, stderr)
			}
			if !utf8.ValidString(stderr) || strings.ContainsAny(stderr, "\u009b\u202e\x1b") {
				t.Fatalf("unsanitized stderr %q", stderr)
			}
			if tc.name == "empty nmaprun" && len(r.Targets) != 0 {
				t.Fatalf("targets %v", r.Targets)
			}
		})
	}
}

func TestCheckEndToEndWithRealProbes(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local discovery is Linux-only")
	}
	tlsAddr := tlsServer(t, caddyLikeTLS(t))
	ssh := sshServer(t, "SSH-2.0-OpenSSH_10.0", makeKEXINIT("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519"))
	smtp := smtpServer(t)
	port := func(a string) int {
		_, p, _ := net.SplitHostPort(a)
		n, _ := strconv.Atoi(p)
		return n
	}
	pTLS, pSSH, pSMTP := port(tlsAddr), port(ssh), port(smtp)
	sockets := []discover.RawSocket{
		{Proto: report.SocketTCP, Addr: netip.MustParseAddr("127.0.0.1"), Port: pTLS, NetNS: string(discover.NetNSHost)},
		{Proto: report.SocketTCP, Addr: netip.MustParseAddr("127.0.0.1"), Port: pSSH, NetNS: string(discover.NetNSHost)},
		{Proto: report.SocketTCP, Addr: netip.MustParseAddr("127.0.0.1"), Port: pSMTP, NetNS: string(discover.NetNSHost)},
		{Proto: report.SocketTCP, Addr: netip.MustParseAddr("127.0.0.1"), Port: 2019, NetNS: string(discover.NetNSHost)},
	}
	route := map[string]string{tlsAddr: tlsAddr, ssh: ssh, smtp: smtp}
	registry, audited := withAuditScanner(scanners)
	deps := discoveryDeps{
		privilege:  testPrivilege{euid: 1000},
		files:      fixtureFiles{base: checkFixture(t)},
		sockets:    func(string) ([]discover.RawSocket, []report.Unchecked, error) { return sockets, nil, nil },
		localAddrs: noLocalAddrs,
		dialer:     &routeDialer{route: route},
		clock:      stillClock{},
		hostname:   func() (string, error) { return "testhost", nil },
		scanners:   registry,
		tools:      append(append([]catalog.Tool{}, catalog.Default.Tools...), auditTool),
	}
	args := []string{"--" + string(FlagFormat), string(FormatJSON), "--" + string(FlagTimeout) + "=2s", "--" + string(FlagSniffTimeout) + "=500ms", "--" + string(FlagTLSName), "example.org:" + strconv.Itoa(pTLS)}
	code, r, _, stderr := runDiscoveryCLI(t, runCheck, args, deps)
	if stderr != "" {
		t.Fatalf("stderr %q", stderr)
	}
	byID := map[string]report.Target{}
	for _, target := range r.Targets {
		byID[target.ID] = target
	}
	tlsID := "tls://example.org:" + strconv.Itoa(pTLS)
	sshID := "ssh://testhost:" + strconv.Itoa(pSSH)
	smtpID := "smtp://testhost:" + strconv.Itoa(pSMTP)
	auditID := "audit://x509-file/etc/ssl/certs/web.pem"
	// The real caddyfile audit is registered and grades the fixture Caddyfile.
	caddyID := discover.AuditTargetID(catalog.ToolCaddyfile, "/etc/caddy/Caddyfile")
	if len(r.Targets) != 5 || byID[tlsID].Address != "127.0.0.1:"+strconv.Itoa(pTLS) || byID[sshID].Address != "127.0.0.1:"+strconv.Itoa(pSSH) || byID[smtpID].Address != "127.0.0.1:"+strconv.Itoa(pSMTP) || byID[auditID].Tool != catalog.ToolX509File || byID[caddyID].Tool != catalog.ToolCaddyfile {
		t.Fatalf("targets %+v", r.Targets)
	}
	wantCaddy := map[catalog.Reason]catalog.Outcome{
		catalog.ReasonCaddyTLSCurvesUnset:         catalog.Warn,
		catalog.ReasonCaddyTLSKeyTypeDefault:      catalog.Warn,
		catalog.ReasonCaddyTLSProtocolsAllowTLS12: catalog.Warn,
	}
	if got := reasonOutcomes(byID[caddyID]); fmt.Sprint(got) != fmt.Sprint(wantCaddy) {
		t.Fatalf("caddy reasons %v", got)
	}
	wantTLS := map[catalog.Reason]catalog.Outcome{
		catalog.ReasonTLSGroupsDefaultHybrid:          catalog.Pass,
		catalog.ReasonTLSGroupsClassicalAcceptedAlone: catalog.Warn,
		catalog.ReasonTLSGroupsNoInterimFallback:      catalog.Info,
		catalog.ReasonTLSVersionsTls12Accepted:        catalog.Warn,
		catalog.ReasonTLSCertificateKeyP256:           catalog.Warn,
	}
	if got := reasonOutcomes(byID[tlsID]); fmt.Sprint(got) != fmt.Sprint(wantTLS) {
		t.Fatalf("tls reasons %v", got)
	}
	wantSSH := map[catalog.Reason]catalog.Outcome{
		catalog.ReasonSSHKEXMlkemHybridOffered:      catalog.Pass,
		catalog.ReasonSSHKEXWeakCurveKEXOffered:     catalog.Info,
		catalog.ReasonSSHHostkeysNoPQHostkeyOffered: catalog.Warn,
		catalog.ReasonSSHHostkeysEd25519Offered:     catalog.Info,
		catalog.ReasonSSHVersionOpenSSH99To105:      catalog.Info,
	}
	if got := reasonOutcomes(byID[sshID]); fmt.Sprint(got) != fmt.Sprint(wantSSH) {
		t.Fatalf("ssh reasons %v", got)
	}
	wantSMTP := map[catalog.Reason]catalog.Outcome{catalog.ReasonSTARTTLSOfferedNo: catalog.Fail}
	if byID[smtpID].Tool != catalog.ToolSMTPSTARTTLS || fmt.Sprint(reasonOutcomes(byID[smtpID])) != fmt.Sprint(wantSMTP) {
		t.Fatalf("smtp target %+v", byID[smtpID])
	}
	if len(*audited) != 1 {
		t.Fatalf("audit scanner saw %v", *audited)
	}
	var unchecked []string
	for _, u := range r.Unchecked {
		unchecked = append(unchecked, string(u.Reason)+" "+u.Subject)
	}
	sort.Strings(unchecked)
	want := []string{
		"no_tool tcp 127.0.0.1:2019",
		"tls_name_unknown *.wild.example.org",
		"unsupported_package_manager package manager",
	}
	sort.Strings(want)
	if fmt.Sprint(unchecked) != fmt.Sprint(want) {
		t.Fatalf("unchecked %v", unchecked)
	}
	if r.Coverage == nil || len(r.Coverage.ProtocolsNotSupported) != len(catalog.OpenGaps()) {
		t.Fatalf("coverage %+v", r.Coverage)
	}
	if code != 1 || r.Summary.Warn != 3 || r.Summary.Pass != 1 || r.Summary.Fail != 1 || r.Summary.Targets != 5 {
		t.Fatalf("exit %d summary %+v", code, r.Summary)
	}
	if deps.dialer.(*routeDialer).count("127.0.0.1:2019") != 0 {
		t.Fatal("dialed 2019")
	}
}

func TestDiscoveryFlagErrors(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "fifo")
	writable := filepath.Join(dir, "gw")
	if err := os.Mkdir(writable, 0o775); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(writable, 0o775)
	tests := []struct {
		args []string
		want string
	}{
		{[]string{"--" + string(FlagTLSName), "not a name"}, "invalid --name"},
		{[]string{"--" + string(FlagTLSName), "example.org:2019"}, "port 2019 (Caddy admin API) is never probed"},
		{[]string{"--" + string(FlagSkipPort), "0"}, "port must be in 1..65535"},
		{[]string{"--" + string(FlagAllowRoot), writable}, "unsafe --allow-root " + writable + ": "},
		{[]string{"--" + string(FlagAllowRoot), "relative/dir"}, "invalid path"},
		{[]string{"--" + string(FlagFormat), string(FormatMarkdown)}, "invalid check options"},
		{[]string{"extra-argument"}, "invalid check options"},
	}
	for _, tc := range tests {
		t.Run(strings.Join(tc.args, " "), func(t *testing.T) { assertDiscoveryFlagError(t, tc.args, tc.want) })
	}
	t.Run("FIFO allow-root", func(t *testing.T) {
		createFIFOOrSkip(t, fifo, 0o644)
		assertDiscoveryFlagError(t, []string{"--" + string(FlagAllowRoot), fifo}, "--allow-root "+fifo+": not a directory")
	})
}

func assertDiscoveryFlagError(t *testing.T, args []string, want string) {
	t.Helper()
	done := make(chan struct{})
	var code int
	var stderr string
	go func() {
		defer close(done)
		code, _, _, stderr = runDiscoveryCLI(t, runCheck, args, discoveryDeps{})
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatalf("%v did not return within 1s", args)
	}
	if code != 2 || !strings.Contains(stderr, want) {
		t.Errorf("%v: exit %d stderr %q; want %q", args, code, stderr, want)
	}
}

func TestDiscoveryCommandsRegistered(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{string(FlagHelpLong)}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "  "+string(CommandCheck)+" ") || !strings.Contains(out.String(), "  "+string(CommandDiscover)+" ") {
		t.Fatalf("help %q", out.String())
	}
	for _, name := range []CommandName{CommandCheck, CommandDiscover} {
		out.Reset()
		if code := run([]string{string(CommandHelp), string(name)}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "-"+string(FlagSniffAll)) {
			t.Fatalf("help %s: %q", name, out.String())
		}
	}
	if !strings.Contains(out.String(), "-"+string(FlagTLSName)) {
		t.Fatal("discover help lacks --name")
	}
	out.Reset()
	_ = run([]string{string(CommandHelp), string(CommandCheck)}, &out, &errOut)
	if !strings.Contains(out.String(), "-"+string(FlagFromNmap)) {
		t.Fatal("check help lacks --from-nmap")
	}
}
