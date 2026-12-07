// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// Bounds on /proc/net parsing.
const (
	maxProcLineBytes = 512
	maxProcLines     = 65536
	MaxSockets       = 500
)

// Socket states in /proc/net: TCP LISTEN and the unconnected UDP state.
type procState string

const (
	procStateTCPListen procState = "0A"
	procStateUDPClose  procState = "07"
)

// RawSocket is one listening socket read from a /proc/net table.
type RawSocket struct {
	Proto report.SocketProto
	Addr  netip.Addr
	Port  int
	UID   int
	Inode uint64
	NetNS string
}

// ProcNetTable parses one /proc/net/{tcp,tcp6,udp,udp6} table and returns
// the listening entries. Lines longer than 512 bytes or malformed are
// skipped; after 65536 lines the rest is not read and truncated is set.
func ProcNetTable(r io.Reader, proto report.SocketProto, ipv6 bool) (sockets []RawSocket, truncated bool, err error) {
	want := procStateTCPListen
	if proto == report.SocketUDP {
		want = procStateUDPClose
	}
	br := bufio.NewReaderSize(r, 4096)
	lines := 0
	for {
		line, tooLong, rerr := readBoundedLine(br, maxProcLineBytes)
		if rerr != nil && rerr != io.EOF {
			return sockets, truncated, rerr
		}
		if len(line) > 0 || tooLong {
			lines++
			if lines > maxProcLines {
				return sockets, true, nil
			}
			if lines > 1 && !tooLong {
				if s, ok := parseProcNetLine(line, want, proto, ipv6); ok {
					sockets = append(sockets, s)
				}
			}
		}
		if rerr == io.EOF {
			return sockets, false, nil
		}
	}
}

// readBoundedLine returns the next line without its newline. A line longer
// than max is consumed and reported with tooLong set and no content.
func readBoundedLine(br *bufio.Reader, max int) ([]byte, bool, error) {
	var line []byte
	tooLong := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLong {
			if len(line)+len(chunk) > max+1 {
				tooLong = true
				line = nil
			} else {
				line = append(line, chunk...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if len(line) > 0 && line[len(line)-1] == '\n' {
			line = line[:len(line)-1]
		}
		if err != nil {
			return line, tooLong, err
		}
		return line, tooLong, nil
	}
}

func parseProcNetLine(line []byte, want procState, proto report.SocketProto, ipv6 bool) (RawSocket, bool) {
	fields := strings.Fields(string(line))
	if len(fields) < 10 {
		return RawSocket{}, false
	}
	if procState(strings.ToUpper(fields[3])) != want {
		return RawSocket{}, false
	}
	addr, port, ok := parseProcAddr(fields[1], ipv6)
	if !ok {
		return RawSocket{}, false
	}
	uid, err := strconv.Atoi(fields[7])
	if err != nil || uid < 0 {
		return RawSocket{}, false
	}
	inode, err := strconv.ParseUint(fields[9], 10, 64)
	if err != nil {
		return RawSocket{}, false
	}
	return RawSocket{Proto: proto, Addr: addr, Port: port, UID: uid, Inode: inode}, true
}

// parseProcAddr decodes "ADDR:PORT". The address is the kernel's network
// order bytes printed as native-endian 32-bit words (four words for IPv6).
func parseProcAddr(field string, ipv6 bool) (netip.Addr, int, bool) {
	hexAddr, hexPort, ok := strings.Cut(field, ":")
	if !ok || len(hexPort) != 4 {
		return netip.Addr{}, 0, false
	}
	port64, err := strconv.ParseUint(hexPort, 16, 16)
	if err != nil {
		return netip.Addr{}, 0, false
	}
	raw, err := hex.DecodeString(hexAddr)
	if err != nil || (ipv6 && len(raw) != 16) || (!ipv6 && len(raw) != 4) {
		return netip.Addr{}, 0, false
	}
	var out [16]byte
	for word := 0; word < len(raw)/4; word++ {
		v := binary.BigEndian.Uint32(raw[word*4:])
		binary.NativeEndian.PutUint32(out[word*4:], v)
	}
	if !ipv6 {
		return netip.AddrFrom4([4]byte(out[:4])), int(port64), true
	}
	return netip.AddrFrom16(out), int(port64), true
}

func v4(a, b, c, d byte, bits int) netip.Prefix {
	return netip.PrefixFrom(netip.AddrFrom4([4]byte{a, b, c, d}), bits)
}

var (
	loopbackPrefixes  = []netip.Prefix{v4(127, 0, 0, 0, 8), netip.MustParsePrefix("::1/128")}
	linkLocalPrefixes = []netip.Prefix{v4(169, 254, 0, 0, 16), netip.MustParsePrefix("fe80::/10")}
	privatePrefixes   = []netip.Prefix{v4(10, 0, 0, 0, 8), v4(172, 16, 0, 0, 12), v4(192, 168, 0, 0, 16), v4(100, 64, 0, 0, 10), netip.MustParsePrefix("fc00::/7")}
	reservedPrefixes  = []netip.Prefix{
		v4(224, 0, 0, 0, 4), netip.MustParsePrefix("ff00::/8"), v4(255, 255, 255, 255, 32), v4(0, 0, 0, 0, 8), v4(240, 0, 0, 0, 4),
		v4(192, 0, 2, 0, 24), v4(198, 51, 100, 0, 24), v4(203, 0, 113, 0, 24), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("3fff::/20"),
		v4(198, 18, 0, 0, 15), v4(192, 0, 0, 0, 24), v4(192, 88, 99, 0, 24),
		netip.MustParsePrefix("::ffff:0:0/96"), netip.MustParsePrefix("::/96"), netip.MustParsePrefix("64:ff9b::/96"), netip.MustParsePrefix("64:ff9b:1::/48"),
		netip.MustParsePrefix("100::/64"), netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2002::/16"), netip.MustParsePrefix("5f00::/16"),
	}
)

func inAny(addr netip.Addr, prefixes []netip.Prefix) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// Scope classifies a bound address (plan section 1.3). The any-addresses
// 0.0.0.0 and :: listen on every interface and are public.
func Scope(addr netip.Addr) report.SocketScope {
	if addr.IsUnspecified() {
		return report.ScopePublic
	}
	switch {
	case inAny(addr, loopbackPrefixes):
		return report.ScopeLoopback
	case inAny(addr, linkLocalPrefixes):
		return report.ScopeLinkLocal
	case inAny(addr, privatePrefixes):
		return report.ScopePrivate
	case inAny(addr, reservedPrefixes):
		return report.ScopeReserved
	}
	return report.ScopePublic
}

// DialAddress maps a bound address to the address a local probe connects
// to: the any-addresses become the loopback address of their family.
func DialAddress(addr netip.Addr, port int) string {
	switch {
	case addr == netip.IPv4Unspecified():
		addr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	case addr == netip.IPv6Unspecified():
		addr = netip.IPv6Loopback()
	}
	return netip.AddrPortFrom(addr, uint16(port)).String()
}

// SocketSubject is the unchecked subject for a socket: "tcp 127.0.0.1:443".
func SocketSubject(proto report.SocketProto, addr netip.Addr, port int) string {
	return fmt.Sprintf("%s %s", proto, netip.AddrPortFrom(addr, uint16(port)))
}
