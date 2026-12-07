// SPDX-License-Identifier: Apache-2.0
package discover

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

const procHeader = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"

func procLine(n int, local, state string, uid int, inode uint64) string {
	return fmt.Sprintf("%4d: %s 00000000:0000 %s 00000000:00000000 00:00000000 00000000 %5d        0 %d 1 0000000000000000 100 0 0 10 0\n", n, local, state, uid, inode)
}

func skipBigEndian(t *testing.T) {
	t.Helper()
	if binary.NativeEndian.Uint16([]byte{1, 0}) != 1 {
		t.Skip("fixtures are written for little-endian hosts")
	}
}

func TestProcNetTableIPv4(t *testing.T) {
	skipBigEndian(t)
	table := procHeader +
		procLine(0, "0100007F:0277", string(procStateTCPListen), 0, 101) +
		procLine(1, "00000000:0016", string(procStateTCPListen), 0, 102) +
		procLine(2, "0100007F:0277", "01", 1000, 103) +
		"   3: garbage line\n" +
		procLine(4, "0100007F:ZZZZ", string(procStateTCPListen), 0, 104) +
		procLine(5, "0200A8C0:01BB", "0a", 33, 105)
	got, truncated, err := ProcNetTable(strings.NewReader(table), report.SocketTCP, false)
	if err != nil || truncated {
		t.Fatalf("err=%v truncated=%v", err, truncated)
	}
	want := []RawSocket{
		{Proto: report.SocketTCP, Addr: netip.AddrFrom4([4]byte{127, 0, 0, 1}), Port: 631, UID: 0, Inode: 101},
		{Proto: report.SocketTCP, Addr: netip.IPv4Unspecified(), Port: 22, UID: 0, Inode: 102},
		{Proto: report.SocketTCP, Addr: netip.AddrFrom4([4]byte{192, 168, 0, 2}), Port: 443, UID: 33, Inode: 105},
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %v\nwant %v", got, want)
	}
}

func TestProcNetTableIPv6AndUDP(t *testing.T) {
	skipBigEndian(t)
	tcp6 := procHeader +
		procLine(0, "00000000000000000000000001000000:20FB", string(procStateTCPListen), 0, 201) +
		procLine(1, "B80D0120000000000000000001000000:0016", string(procStateTCPListen), 0, 202) +
		procLine(2, "00000000000000000000000000000000:0019", string(procStateTCPListen), 0, 203)
	got, _, err := ProcNetTable(strings.NewReader(tcp6), report.SocketTCP, true)
	if err != nil || len(got) != 3 {
		t.Fatalf("got %v err=%v", got, err)
	}
	for i, want := range []string{"[::1]:8443", "[2001:db8::1]:22", "[::]:25"} {
		if s := netip.AddrPortFrom(got[i].Addr, uint16(got[i].Port)).String(); s != want {
			t.Errorf("socket %d: %s; want %s", i, s, want)
		}
	}
	udp := procHeader + procLine(0, "00000000:CA6C", string(procStateUDPClose), 0, 301) + procLine(1, "0100007F:0035", "01", 0, 302) + procLine(2, "00000000:0035", string(procStateTCPListen), 0, 303)
	got, _, err = ProcNetTable(strings.NewReader(udp), report.SocketUDP, false)
	if err != nil || len(got) != 1 || got[0].Port != 51820 || got[0].Proto != report.SocketUDP {
		t.Fatalf("udp got %v err=%v", got, err)
	}
}

func TestProcNetTCP6IPv4MappedFixture(t *testing.T) {
	skipBigEndian(t)
	data, err := os.ReadFile(filepath.Join("..", "testdata", "fixtures", "procnet", "tcp6-ipv4-mapped.txt"))
	if err != nil {
		t.Fatal(err)
	}
	sockets, truncated, err := ProcNetTable(strings.NewReader(string(data)), report.SocketTCP, true)
	if err != nil || truncated || len(sockets) != 1 {
		t.Fatalf("sockets=%+v truncated=%v err=%v", sockets, truncated, err)
	}
	if !sockets[0].Addr.Is4In6() || sockets[0].Addr.String() != "::ffff:192.0.2.10" {
		t.Fatalf("mapped address = %s", sockets[0].Addr)
	}
}

func TestProcNetTableBounds(t *testing.T) {
	skipBigEndian(t)
	var b strings.Builder
	b.WriteString(procHeader)
	b.WriteString(strings.Repeat("x", 4000) + "\n")
	for i := 0; i < 100000; i++ {
		b.WriteString(procLine(i, "0100007F:0277", "01", 0, uint64(i)))
	}
	got, truncated, err := ProcNetTable(strings.NewReader(b.String()), report.SocketTCP, false)
	if err != nil || !truncated || len(got) != 0 {
		t.Fatalf("got %d err=%v truncated=%v", len(got), err, truncated)
	}
	long := procHeader + procLine(0, "0100007F:0016", string(procStateTCPListen), 0, 1)[:20] + strings.Repeat(" ", 600) + "\n" + procLine(1, "0100007F:0016", string(procStateTCPListen), 7, 2)
	got, truncated, err = ProcNetTable(strings.NewReader(long), report.SocketTCP, false)
	if err != nil || truncated || len(got) != 1 || got[0].UID != 7 {
		t.Fatalf("overlong line not skipped: %v %v %v", got, truncated, err)
	}
}

func TestScopeTable(t *testing.T) {
	private := func(s string) string { return s }
	cases := map[string]report.SocketScope{
		"127.0.0.1":                  report.ScopeLoopback,
		"127.8.9.10":                 report.ScopeLoopback,
		"::1":                        report.ScopeLoopback,
		"169.254.1.1":                report.ScopeLinkLocal,
		"fe80::1":                    report.ScopeLinkLocal,
		private("10." + "1.2.3"):     report.ScopePrivate,
		private("172." + "16.0.1"):   report.ScopePrivate,
		private("172." + "31.255.1"): report.ScopePrivate,
		private("192." + "168.1.1"):  report.ScopePrivate,
		private("100." + "64.0.1"):   report.ScopePrivate,
		"fc00::1":                    report.ScopePrivate,
		"224.0.0.1":                  report.ScopeReserved,
		"255.255.255.255":            report.ScopeReserved,
		"0.0.0.5":                    report.ScopeReserved,
		"240.0.0.1":                  report.ScopeReserved,
		"192.0.2.1":                  report.ScopeReserved,
		"198.51.100.7":               report.ScopeReserved,
		"203.0.113.9":                report.ScopeReserved,
		"198.18.0.1":                 report.ScopeReserved,
		"2001:db8::1":                report.ScopeReserved,
		"ff02::1":                    report.ScopeReserved,
		"::ffff:192.0.2.1":           report.ScopeReserved,
		"::192.0.2.1":                report.ScopeReserved,
		"64:ff9b::1":                 report.ScopeReserved,
		"8.8.8.8":                    report.ScopePublic,
		"2606:4700::1111":            report.ScopePublic,
		"0.0.0.0":                    report.ScopePublic,
		"::":                         report.ScopePublic,
		private("172." + "32.0.1"):   report.ScopePublic,
	}
	for raw, want := range cases {
		if got := Scope(netip.MustParseAddr(raw)); got != want {
			t.Errorf("%s: %s; want %s", raw, got, want)
		}
	}
}

func TestDialAddressMapsAnyAddress(t *testing.T) {
	for _, tc := range []struct {
		addr netip.Addr
		want string
	}{
		{netip.IPv4Unspecified(), "127.0.0.1:443"},
		{netip.IPv6Unspecified(), "[::1]:443"},
		{netip.MustParseAddr("192.0.2.4"), "192.0.2.4:443"},
	} {
		if got := DialAddress(tc.addr, 443); got != tc.want {
			t.Errorf("%v: %s; want %s", tc.addr, got, tc.want)
		}
	}
}

func TestCapUncheckedOverflowMarker(t *testing.T) {
	var entries []report.Unchecked
	for i := 0; i < 600; i++ {
		entries = append(entries, NewUnchecked(report.UncheckedKindSocket, fmt.Sprint(i), report.UncheckedUnknownProtocol, ""))
	}
	got := CapUnchecked(entries)
	last := got[len(got)-1]
	if len(got) != MaxUnchecked || last.Kind != report.UncheckedKindUnchecked || last.Reason != report.UncheckedTruncated || last.Detail != "omitted 100" {
		t.Fatalf("len=%d last=%+v", len(got), last)
	}
	long := NewUnchecked(report.UncheckedKindFile, strings.Repeat("s", 500), report.UncheckedTruncated, strings.Repeat("d\x1b", 500))
	if len(long.Subject) > 128 || len(long.Detail) > 256 || strings.ContainsRune(long.Detail, 0x1b) {
		t.Fatalf("unbounded or unsanitized entry: %d %d", len(long.Subject), len(long.Detail))
	}
}
