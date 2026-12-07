// SPDX-License-Identifier: Apache-2.0
package discover

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

const nmapPrologue = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<?xml-stylesheet href="file:///usr/share/nmap/nmap.xsl" type="text/xsl"?>
<nmaprun scanner="nmap" args="nmap -sT -oX - 192.0.2.10" start="1765000000" version="7.992" xmloutputversion="1.05">
`

func nmapHost(addr string, state NmapHostState, hostnames, ports string) string {
	return fmt.Sprintf(`<host><status state="%s" reason="syn-ack"/><address addr="%s" addrtype="ipv4"/><address addr="00:00:5E:00:53:01" addrtype="mac"/><hostnames>%s</hostnames><ports>%s</ports></host>
`, state, addr, hostnames, ports)
}

func nmapPort(proto NmapProtocol, port int, state NmapState, service string) string {
	return fmt.Sprintf(`<port protocol="%s" portid="%d"><state state="%s" reason="syn-ack"/>%s</port>`, proto, port, state, service)
}

func nmapDoc(body string) string { return nmapPrologue + body + "</nmaprun>\n" }

func TestNmapXMLTypicalDocument(t *testing.T) {
	doc := nmapDoc(nmapHost("192.0.2.10", NmapHostUp,
		`<hostname name="www.example.org" type="user"/><hostname name="ptr.example.org" type="PTR"/>`,
		nmapPort(NmapTCP, 443, NmapOpen, `<service name="https" product="nginx" version="1.24.0" tunnel="ssl" method="probed" conf="10"><cpe>cpe:/a:nginx:nginx:1.24.0</cpe></service>`)+
			nmapPort(NmapTCP, 22, NmapOpen, `<service name="ssh" method="table" conf="3"/>`)+
			nmapPort(NmapTCP, 25, NmapClosed, "")+
			nmapPort(NmapTCP, 8080, NmapOpenFiltered, `<service name="http-proxy"/>`)+
			nmapPort(NmapUDP, 51820, NmapOpenFiltered, `<service name="wireguard"/>`)+
			nmapPort(NmapUDP, 53, NmapClosed, ""),
	) + nmapHost("192.0.2.11", NmapHostDown, "", ""))
	scan, err := ReadNmapXML(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	if len(scan.Hosts) != 1 {
		t.Fatalf("hosts %+v", scan.Hosts)
	}
	h := scan.Hosts[0]
	if h.Addr.String() != "192.0.2.10" || h.Label != "www.example.org" || fmt.Sprint(h.Names) != "[www.example.org ptr.example.org]" {
		t.Fatalf("host %+v", h)
	}
	if fmt.Sprint(h.Ports) != "[{443 nmap: https ssl nginx 1.24.0} {22 nmap: ssh}]" {
		t.Fatalf("ports %+v", h.Ports)
	}
	want := []report.Unchecked{
		{Kind: report.UncheckedKindSocket, Subject: "tcp 192.0.2.10:8080", Reason: report.UncheckedSniffInconclusive, Detail: "nmap open|filtered; nmap: http-proxy"},
		{Kind: report.UncheckedKindUDP, Subject: "udp 192.0.2.10:51820", Reason: report.UncheckedUDPNotProbeable, Detail: "nmap: wireguard"},
		{Kind: report.UncheckedKindSocket, Subject: "192.0.2.11", Reason: report.UncheckedUnreachable, Detail: "nmap: host down"},
	}
	if fmt.Sprint(scan.Unchecked) != fmt.Sprint(want) {
		t.Fatalf("unchecked %+v\nwant %+v", scan.Unchecked, want)
	}
}

func TestNmapXMLAllDTDElementsFixture(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", "nmap-samples", "all-elements.xml"))
	if err != nil {
		t.Fatal(err)
	}
	scan, err := ReadNmapXML(strings.NewReader(string(data)))
	if err != nil {
		t.Fatalf("hand-written all-elements fixture rejected: %v", err)
	}
	if len(scan.Hosts) != 1 || len(scan.Hosts[0].Ports) != 1 {
		t.Fatalf("fixture produced unexpected scan: %+v", scan)
	}
}

func TestNmapXMLEmptyAndInvalid(t *testing.T) {
	scan, err := ReadNmapXML(strings.NewReader(nmapDoc("")))
	if err != nil || len(scan.Hosts) != 0 || len(scan.Unchecked) != 0 {
		t.Fatalf("empty: %+v %v", scan, err)
	}
	for name, doc := range map[string]string{
		"not xml":         "this is not XML at all",
		"wrong root":      `<?xml version="1.0"?><html></html>`,
		"utf-16":          `<?xml version="1.0" encoding="UTF-16"?><nmaprun></nmaprun>`,
		"invalid utf-8":   nmapDoc(nmapHost("192.0.2.1", NmapHostUp, "<hostname name=\"bad\xff\xfe.example.org\" type=\"user\"/>", "")),
		"unknown state":   nmapDoc(nmapHost("192.0.2.1", NmapHostUp, "", nmapPort(NmapTCP, 1, NmapState("ajar"), ""))),
		"unknown proto":   nmapDoc(nmapHost("192.0.2.1", NmapHostUp, "", nmapPort(NmapProtocol(string(catalog.TLSServiceTunnelQUIC)), 1, NmapOpen, ""))),
		"bad address":     nmapDoc(nmapHost("not-an-ip", NmapHostUp, "", "")),
		"truncated":       nmapPrologue + "<host>",
		"unknown entity":  nmapDoc("&nbsp;"),
		"host no address": nmapDoc(`<host><status state="up"/></host>`),
		"host no status":  nmapDoc(`<host><address addr="192.0.2.1" addrtype="ipv4"/></host>`),
		"status no state": nmapDoc(`<host><status reason="syn-ack"/><address addr="192.0.2.1" addrtype="ipv4"/></host>`),
		"port no state":   nmapDoc(nmapHost("192.0.2.1", NmapHostUp, "", `<port protocol="tcp" portid="22"><service name="ssh"/></port>`)),
		"portid zero":     nmapDoc(nmapHost("192.0.2.1", NmapHostUp, "", nmapPort(NmapTCP, 0, NmapOpen, ""))),
		"portid too big":  nmapDoc(nmapHost("192.0.2.1", NmapHostUp, "", nmapPort(NmapTCP, 65536, NmapOpen, ""))),
		"state no value":  nmapDoc(nmapHost("192.0.2.1", NmapHostUp, "", `<port protocol="tcp" portid="22"><state reason="syn-ack"/></port>`)),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadNmapXML(strings.NewReader(doc)); !errors.Is(err, ErrInvalidNmap) {
				t.Fatalf("err=%v", err)
			}
		})
	}
}

func TestNmapXMLSizeBoundary(t *testing.T) {
	base := nmapDoc(nmapHost("192.0.2.10", NmapHostUp, "", nmapPort(NmapTCP, 22, NmapOpen, "")))
	pad := MaxNmapBytes - len(base) - len("<!---->")
	exact := strings.Replace(base, "</nmaprun>", "<!--"+strings.Repeat("p", pad)+"--></nmaprun>", 1)
	if len(exact) != MaxNmapBytes {
		t.Fatalf("fixture length %d", len(exact))
	}
	if scan, err := ReadNmapXML(strings.NewReader(exact)); err != nil || len(scan.Hosts) != 1 {
		t.Fatalf("exactly 16 MiB rejected: %v", err)
	}
	var tooLarge *ErrTooLarge
	if _, err := ReadNmapXML(strings.NewReader(exact + " ")); !errors.As(err, &tooLarge) || err.Error() != "larger than 16 MiB" {
		t.Fatalf("16 MiB + 1: %v", err)
	}
}

// repeatReader yields n bytes of filler without holding them in memory.
type repeatReader struct{ n int64 }

func (r *repeatReader) Read(p []byte) (int, error) {
	if r.n <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > r.n {
		p = p[:r.n]
	}
	for i := range p {
		p[i] = 'a'
	}
	r.n -= int64(len(p))
	return len(p), nil
}

func allocated(fn func()) uint64 {
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	fn()
	runtime.ReadMemStats(&after)
	return after.TotalAlloc - before.TotalAlloc
}

func TestNmapXMLHostileInputIsBounded(t *testing.T) {
	var err error
	if n := allocated(func() { _, err = ReadNmapXML(&repeatReader{n: 100 << 20}) }); n > 96<<20 {
		t.Fatalf("100 MiB input allocated %d bytes", n)
	}
	var tooLarge *ErrTooLarge
	if !errors.As(err, &tooLarge) {
		t.Fatalf("100 MiB: %v", err)
	}
	deep := nmapPrologue + strings.Repeat("<a>", 10000) + strings.Repeat("</a>", 10000) + "</nmaprun>"
	if _, err := ReadNmapXML(strings.NewReader(deep)); !errors.Is(err, ErrInvalidNmap) || !strings.Contains(err.Error(), "nesting deeper than 16") {
		t.Fatalf("deep nesting: %v", err)
	}
	var entities strings.Builder
	entities.WriteString(`<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY lol0 "lol">`)
	for i := 1; i <= 9; i++ {
		entities.WriteString(fmt.Sprintf(`<!ENTITY lol%d "%s">`, i, strings.Repeat(fmt.Sprintf("&lol%d;", i-1), 10)))
	}
	entities.WriteString(`]><nmaprun>` + nmapHost("192.0.2.1", NmapHostUp, `<hostname name="&lol9;" type="user"/>`, "") + `</nmaprun>`)
	if n := allocated(func() { _, err = ReadNmapXML(strings.NewReader(entities.String())) }); n > 16<<20 {
		t.Fatalf("entity expansion allocated %d bytes", n)
	}
	if !errors.Is(err, ErrInvalidNmap) {
		t.Fatalf("billion laughs: %v", err)
	}
	marker := "passwd-fixture-root:x:0:0"
	passwd := filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwd, []byte(marker), 0o600); err != nil {
		t.Fatal(err)
	}
	xxe := `<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file://` + passwd + `">]><nmaprun>` + nmapHost("192.0.2.1", NmapHostUp, `<hostname name="&xxe;" type="user"/>`, "") + `</nmaprun>`
	_, err = ReadNmapXML(strings.NewReader(xxe))
	if !errors.Is(err, ErrInvalidNmap) || strings.Contains(err.Error(), "passwd-fixture") {
		t.Fatalf("external entity: %v", err)
	}
}

func TestNmapXMLCaps(t *testing.T) {
	long := strings.Repeat("h", 5000) + ".example.org"
	doc := nmapDoc(nmapHost("192.0.2.1", NmapHostUp, `<hostname name="`+long+`" type="user"/>`, ""))
	scan, err := ReadNmapXML(strings.NewReader(doc))
	if err != nil || len(scan.Hosts[0].Label) != 253 || len(scan.Hosts[0].Names) != 0 {
		t.Fatalf("long hostname: %v %+v", err, scan)
	}
	var hosts strings.Builder
	for i := 0; i < 300; i++ {
		hosts.WriteString(nmapHost(fmt.Sprintf("192.0.2.%d", i%250+1), NmapHostUp, "", nmapPort(NmapTCP, 443, NmapOpen, "")))
	}
	scan, err = ReadNmapXML(strings.NewReader(nmapDoc(hosts.String())))
	last := scan.Unchecked[len(scan.Unchecked)-1]
	if err != nil || len(scan.Hosts) != 256 || last.Reason != report.UncheckedTruncated || last.Detail != "omitted 44" {
		t.Fatalf("300 hosts: %v hosts=%d last=%+v", err, len(scan.Hosts), last)
	}
	var ports strings.Builder
	for i := 1; i <= 2000; i++ {
		ports.WriteString(nmapPort(NmapTCP, i, NmapOpen, ""))
	}
	scan, err = ReadNmapXML(strings.NewReader(nmapDoc(nmapHost("192.0.2.2", NmapHostUp, "", ports.String()))))
	if err != nil || len(scan.Hosts[0].Ports) != 1024 || len(scan.Unchecked) != 1 || scan.Unchecked[0].Detail != "omitted 976" {
		t.Fatalf("2000 ports: %v ports=%d unchecked=%+v", err, len(scan.Hosts[0].Ports), scan.Unchecked)
	}
}

func TestNmapHostCapCountsEveryHostElement(t *testing.T) {
	var down strings.Builder
	for i := 0; i < 300; i++ {
		down.WriteString(nmapHost(fmt.Sprintf("192.0.2.%d", i%250+1), NmapHostDown, "", ""))
	}
	scan, err := ReadNmapXML(strings.NewReader(nmapDoc(down.String())))
	if err != nil || len(scan.Hosts) != 0 || len(scan.Unchecked) != 257 {
		t.Fatalf("300 down hosts: err=%v hosts=%d unchecked=%d", err, len(scan.Hosts), len(scan.Unchecked))
	}
	last := scan.Unchecked[256]
	if last.Subject != "nmap hosts" || last.Reason != report.UncheckedTruncated || last.Detail != "omitted 44" {
		t.Fatalf("cap entry %+v", last)
	}
	var mixed strings.Builder
	for i := 0; i < 260; i++ {
		mixed.WriteString(nmapHost(fmt.Sprintf("192.0.2.%d", i%250+1), NmapHostDown, "", ""))
	}
	for i := 0; i < 5; i++ {
		mixed.WriteString(nmapHost("198.51.100.1", NmapHostUp, "", nmapPort(NmapTCP, 443, NmapOpen, "")))
	}
	scan, err = ReadNmapXML(strings.NewReader(nmapDoc(mixed.String())))
	if err != nil || len(scan.Hosts) != 0 || scan.Unchecked[len(scan.Unchecked)-1].Detail != "omitted 9" {
		t.Fatalf("mixed: err=%v hosts=%d last=%+v", err, len(scan.Hosts), scan.Unchecked[len(scan.Unchecked)-1])
	}
}

func TestNmapPerHostCaps(t *testing.T) {
	var hostnames strings.Builder
	for i := 0; i < 100; i++ {
		hostnames.WriteString(fmt.Sprintf(`<hostname name="h%03d.example.org" type="user"/>`, i))
	}
	var udp strings.Builder
	for i := 1; i <= 2000; i++ {
		udp.WriteString(nmapPort(NmapUDP, i, NmapOpenFiltered, ""))
	}
	scan, err := ReadNmapXML(strings.NewReader(nmapDoc(nmapHost("192.0.2.3", NmapHostUp, hostnames.String(), udp.String()+nmapPort(NmapTCP, 443, NmapOpen, "")))))
	if err != nil || len(scan.Hosts) != 1 {
		t.Fatalf("err=%v hosts=%d", err, len(scan.Hosts))
	}
	if h := scan.Hosts[0]; len(h.Names) != MaxNmapHostnames || h.Label != "h000.example.org" || len(h.Ports) != 1 {
		t.Fatalf("names=%d label=%q ports=%d", len(h.Names), h.Label, len(h.Ports))
	}
	rows, tail := 0, map[string]report.Unchecked{}
	for _, u := range scan.Unchecked {
		if u.Reason == report.UncheckedUDPNotProbeable {
			rows++
		}
		if u.Reason == report.UncheckedTruncated {
			tail[string(u.Kind)] = u
		}
	}
	if rows != MaxNmapPorts || tail[string(report.UncheckedKindSocket)].Detail != "omitted 976 open|filtered or UDP ports" || tail[string(report.UncheckedKindName)].Detail != "omitted 36 hostnames" {
		t.Fatalf("rows=%d tail=%+v", rows, tail)
	}
}

func TestNmapEnumParsers(t *testing.T) {
	if v, err := ParseNmapState(string(NmapOpenFiltered)); err != nil || v != NmapOpenFiltered {
		t.Fatal(err)
	}
	for _, f := range []func(string) error{
		func(s string) error { _, err := ParseNmapState(s); return err },
		func(s string) error { _, err := ParseNmapProtocol(s); return err },
		func(s string) error { _, err := ParseNmapHostState(s); return err },
		func(s string) error { _, err := ParseNmapAddrType(s); return err },
		func(s string) error { _, err := ParseNmapHostnameType(s); return err },
	} {
		if f("bogus") == nil {
			t.Fatal("parser accepted an unknown value")
		}
	}
}

func TestNmapErrorsAreSanitized(t *testing.T) {
	for name, element := range map[string]string{
		"c1 csi":       "<a\xc2\x9b31m>",
		"bidi":         "<a\xe2\x80\xaeb>",
		"invalid utf8": "<a\xff\xfeb>",
		"escape":       "<a\x1b[2J>",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ReadNmapXML(strings.NewReader(nmapPrologue + element + "</nmaprun>"))
			if !errors.Is(err, ErrInvalidNmap) {
				t.Fatalf("err=%v", err)
			}
			msg := err.Error()
			if !utf8.ValidString(msg) || strings.ContainsAny(msg, "\u009b‮\x1b") || strings.ContainsRune(msg, 0xfffd) && strings.Contains(msg, "\xff") {
				t.Fatalf("unsanitized error %q", msg)
			}
		})
	}
}
