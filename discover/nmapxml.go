// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover/names"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// Bounds of the nmap XML reader (plan section 1.6).
const (
	MaxNmapBytes = 16 << 20
	maxNmapDepth = 16
	MaxNmapHosts = 256
	MaxNmapPorts = 1024
	// MaxNmapHostnames bounds the hostname elements kept per host.
	MaxNmapHostnames = 64
)

// ErrInvalidNmap wraps every parse failure; the CLI maps it to exit 2.
var ErrInvalidNmap = errors.New("invalid nmap XML")

// NmapState is the nmap port state attribute.
type NmapState string

const (
	NmapOpen           NmapState = "open"
	NmapClosed         NmapState = "closed"
	NmapFiltered       NmapState = "filtered"
	NmapUnfiltered     NmapState = "unfiltered"
	NmapOpenFiltered   NmapState = "open|filtered"
	NmapClosedFiltered NmapState = "closed|filtered"
)

// ParseNmapState validates a port state.
func ParseNmapState(raw string) (NmapState, error) {
	switch v := NmapState(raw); v {
	case NmapOpen, NmapClosed, NmapFiltered, NmapUnfiltered, NmapOpenFiltered, NmapClosedFiltered:
		return v, nil
	}
	return "", fmt.Errorf("unknown nmap port state %q", raw)
}

// NmapProtocol is the nmap port protocol attribute.
type NmapProtocol string

const (
	NmapTCP  NmapProtocol = "tcp"
	NmapUDP  NmapProtocol = "udp"
	NmapSCTP NmapProtocol = "sctp"
	NmapIP   NmapProtocol = "ip"
)

// ParseNmapProtocol validates a port protocol.
func ParseNmapProtocol(raw string) (NmapProtocol, error) {
	switch v := NmapProtocol(raw); v {
	case NmapTCP, NmapUDP, NmapSCTP, NmapIP:
		return v, nil
	}
	return "", fmt.Errorf("unknown nmap protocol %q", raw)
}

// NmapHostState is the nmap host status attribute.
type NmapHostState string

const (
	NmapHostUp      NmapHostState = "up"
	NmapHostDown    NmapHostState = "down"
	NmapHostUnknown NmapHostState = "unknown"
	NmapHostSkipped NmapHostState = "skipped"
)

// ParseNmapHostState validates a host state.
func ParseNmapHostState(raw string) (NmapHostState, error) {
	switch v := NmapHostState(raw); v {
	case NmapHostUp, NmapHostDown, NmapHostUnknown, NmapHostSkipped:
		return v, nil
	}
	return "", fmt.Errorf("unknown nmap host state %q", raw)
}

// NmapAddrType is the nmap address type attribute.
type NmapAddrType string

const (
	NmapIPv4 NmapAddrType = "ipv4"
	NmapIPv6 NmapAddrType = "ipv6"
	NmapMAC  NmapAddrType = "mac"
)

// ParseNmapAddrType validates an address type.
func ParseNmapAddrType(raw string) (NmapAddrType, error) {
	switch v := NmapAddrType(raw); v {
	case NmapIPv4, NmapIPv6, NmapMAC:
		return v, nil
	}
	return "", fmt.Errorf("unknown nmap address type %q", raw)
}

// NmapHostnameType is the nmap hostname type attribute.
type NmapHostnameType string

const (
	NmapHostnameUser NmapHostnameType = "user"
	NmapHostnamePTR  NmapHostnameType = "PTR"
)

// ParseNmapHostnameType validates a hostname type.
func ParseNmapHostnameType(raw string) (NmapHostnameType, error) {
	switch v := NmapHostnameType(raw); v {
	case NmapHostnameUser, NmapHostnamePTR:
		return v, nil
	}
	return "", fmt.Errorf("unknown nmap hostname type %q", raw)
}

// nmapElement and nmapAttr name the parts of nmap.dtd that are read.
type nmapElement string
type nmapAttr string

const (
	elemNmapRun   nmapElement = "nmaprun"
	elemHost      nmapElement = "host"
	elemStatus    nmapElement = "status"
	elemAddress   nmapElement = "address"
	elemHostnames nmapElement = "hostnames"
	elemHostname  nmapElement = "hostname"
	elemPorts     nmapElement = "ports"
	elemPort      nmapElement = "port"
	elemState     nmapElement = "state"
	elemService   nmapElement = "service"
)

const (
	attrState    nmapAttr = "state"
	attrAddr     nmapAttr = "addr"
	attrAddrType nmapAttr = "addrtype"
	attrName     nmapAttr = "name"
	attrType     nmapAttr = "type"
	attrProtocol nmapAttr = "protocol"
	attrPortID   nmapAttr = "portid"
	attrProduct  nmapAttr = "product"
	attrVersion  nmapAttr = "version"
	attrTunnel   nmapAttr = "tunnel"
)

const nmapTunnelSSL = string(catalog.TLSServiceTunnelSSL)

// NmapPort is one open TCP port with nmap's service data as a hint only.
type NmapPort struct {
	Port     int
	Hint     string
	Protocol NmapProtocol
}

// NmapHost is one host that nmap reported up.
type NmapHost struct {
	Addr netip.Addr
	// Label is the first user hostname, sanitized and bounded, or the address.
	Label string
	// Names are the SNI candidates: user hostnames, then PTR names.
	Names []string
	Ports []NmapPort
}

// NmapScan is the parsed file.
type NmapScan struct {
	Hosts     []NmapHost
	Unchecked []report.Unchecked
}

func attr(se xml.StartElement, name nmapAttr) string {
	for _, a := range se.Attr {
		if nmapAttr(a.Name.Local) == name && a.Name.Space == "" {
			return a.Value
		}
	}
	return ""
}

type nmapHostState struct {
	state     NmapHostState
	addr      netip.Addr
	userNames []string
	ptrNames  []string
	label     string
	ports     []NmapPort
	omitted   int
	unchecked []report.Unchecked
	// hostnames counts hostname elements; the ones past the cap are omitted.
	hostnames        int
	omittedHostnames int
	// portRows counts the open|filtered and UDP rows; past MaxNmapPorts they are omitted.
	portRows        int
	omittedPortRows int
}

type nmapPortState struct {
	protocol NmapProtocol
	port     int
	state    NmapState
	service  string
}

// maxNmapErrorBytes bounds the decoder text kept in an error message.
const maxNmapErrorBytes = 512

// invalidNmap wraps a parse failure. encoding/xml copies raw element and
// attribute names into its messages, so the text is sanitized here.
func invalidNmap(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidNmap, sanitize.Remote([]byte(fmt.Sprintf(format, args...)), maxNmapErrorBytes))
}

// ReadNmapXML reads an nmap XML document of at most 16 MiB with a strict
// encoding/xml token stream: no entity map, no charset reader, element depth
// capped at 16, 256 host elements (in any state) and 1024 open TCP ports per
// host. Every host needs a status and every port a state.
func ReadNmapXML(r io.Reader) (*NmapScan, error) {
	data, err := ReadBounded(r, MaxNmapBytes)
	if err != nil {
		return nil, err
	}
	d := xml.NewDecoder(bytes.NewReader(data))
	d.Strict = true
	scan := &NmapScan{}
	var stack []nmapElement
	var host *nmapHostState
	var port *nmapPortState
	sawRoot := false
	hostElements := 0
	omittedHosts := 0
	for {
		tok, err := d.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, invalidNmap("%v", err)
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) >= maxNmapDepth {
				return nil, invalidNmap("nesting deeper than %d", maxNmapDepth)
			}
			name := nmapElement(t.Name.Local)
			parent := nmapElement("")
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			stack = append(stack, name)
			if len(stack) == 1 {
				if name != elemNmapRun {
					return nil, invalidNmap("root element is not nmaprun")
				}
				sawRoot = true
				continue
			}
			switch {
			case name == elemHost && parent == elemNmapRun:
				// Every host element counts toward the cap, whatever its state.
				hostElements++
				host = nil
				if hostElements > MaxNmapHosts {
					omittedHosts++
					continue
				}
				host = &nmapHostState{}
			case host == nil:
			case name == elemStatus && parent == elemHost:
				state, err := ParseNmapHostState(attr(t, attrState))
				if err != nil {
					return nil, invalidNmap("%v", err)
				}
				host.state = state
			case name == elemAddress && parent == elemHost:
				kind, err := ParseNmapAddrType(attr(t, attrAddrType))
				if err != nil {
					return nil, invalidNmap("%v", err)
				}
				if kind == NmapMAC || host.addr.IsValid() {
					continue
				}
				addr, err := netip.ParseAddr(attr(t, attrAddr))
				if err != nil || addr.Zone() != "" || (kind == NmapIPv4) != addr.Is4() {
					return nil, invalidNmap("invalid %s address", kind)
				}
				host.addr = addr
			case name == elemHostname && parent == elemHostnames:
				kind, err := ParseNmapHostnameType(attr(t, attrType))
				if err != nil {
					return nil, invalidNmap("%v", err)
				}
				host.hostnames++
				if host.hostnames > MaxNmapHostnames {
					host.omittedHostnames++
					continue
				}
				raw := attr(t, attrName)
				if kind == NmapHostnameUser && host.label == "" {
					host.label = sanitize.Remote([]byte(raw), maxName)
				}
				if clean, ok := names.Clean(raw); ok {
					if kind == NmapHostnameUser {
						host.userNames = append(host.userNames, clean)
					} else {
						host.ptrNames = append(host.ptrNames, clean)
					}
				}
			case name == elemPort && parent == elemPorts:
				proto, err := ParseNmapProtocol(attr(t, attrProtocol))
				if err != nil {
					return nil, invalidNmap("%v", err)
				}
				n, err := strconv.Atoi(attr(t, attrPortID))
				if err != nil || n < 1 || n > 65535 {
					return nil, invalidNmap("invalid portid")
				}
				port = &nmapPortState{protocol: proto, port: n}
			case port != nil && name == elemState && parent == elemPort:
				state, err := ParseNmapState(attr(t, attrState))
				if err != nil {
					return nil, invalidNmap("%v", err)
				}
				port.state = state
			case port != nil && name == elemService && parent == elemPort:
				port.service = serviceHint(t)
			}
		case xml.EndElement:
			if len(stack) == 0 {
				return nil, invalidNmap("unbalanced end element")
			}
			name := stack[len(stack)-1]
			stack = stack[:len(stack)-1]
			switch {
			case name == elemPort && port != nil && host != nil:
				if port.state == "" {
					return nil, invalidNmap("port %d without a state", port.port)
				}
				host.addPort(*port)
				port = nil
			case name == elemHost && host != nil && len(stack) == 1:
				if !host.addr.IsValid() {
					return nil, invalidNmap("host without an IP address")
				}
				if host.state == "" {
					return nil, invalidNmap("host %s without a status", host.addr)
				}
				if host.state != NmapHostUp {
					scan.Unchecked = append(scan.Unchecked, NewUnchecked(report.UncheckedKindSocket, host.addr.String(), report.UncheckedUnreachable, "nmap: host "+string(host.state)))
					host = nil
					continue
				}
				scan.Hosts = append(scan.Hosts, host.finish())
				scan.Unchecked = append(scan.Unchecked, host.unchecked...)
				host = nil
			}
		}
	}
	if !sawRoot {
		return nil, invalidNmap("no nmaprun element")
	}
	if omittedHosts > 0 {
		scan.Unchecked = append(scan.Unchecked, NewUnchecked(report.UncheckedKindSocket, "nmap hosts", report.UncheckedTruncated, omittedDetail(omittedHosts)))
	}
	return scan, nil
}

// serviceHint renders nmap's service data, which never selects a tool.
func serviceHint(se xml.StartElement) string {
	parts := []string{"nmap:"}
	for _, a := range []nmapAttr{attrName} {
		if v := attr(se, a); v != "" {
			parts = append(parts, v)
		}
	}
	if attr(se, attrTunnel) == nmapTunnelSSL {
		parts = append(parts, nmapTunnelSSL)
	}
	for _, a := range []nmapAttr{attrProduct, attrVersion} {
		if v := attr(se, a); v != "" {
			parts = append(parts, v)
		}
	}
	if len(parts) == 1 {
		return ""
	}
	return sanitize.Remote([]byte(strings.Join(parts, " ")), maxHint)
}

func (h *nmapHostState) addPort(p nmapPortState) {
	subject := SocketSubject(report.SocketProto(NmapTCP), h.addr, p.port)
	switch {
	case p.protocol == NmapTCP && p.state == NmapOpen:
		if len(h.ports) >= MaxNmapPorts {
			h.omitted++
			return
		}
		h.ports = append(h.ports, NmapPort{Port: p.port, Hint: p.service, Protocol: NmapTCP})
	case p.protocol == NmapTCP && p.state == NmapOpenFiltered:
		if h.portRow() {
			h.unchecked = append(h.unchecked, NewUnchecked(report.UncheckedKindSocket, subject, report.UncheckedSniffInconclusive, joinDetail("nmap "+string(NmapOpenFiltered), p.service)))
		}
	case p.protocol == NmapUDP && p.state == NmapOpen:
		if len(h.ports) >= MaxNmapPorts {
			h.omitted++
			return
		}
		h.ports = append(h.ports, NmapPort{Port: p.port, Hint: p.service, Protocol: NmapUDP})
	case p.protocol == NmapUDP && p.state == NmapOpenFiltered:
		if h.portRow() {
			subject = SocketSubject(report.SocketUDP, h.addr, p.port)
			h.unchecked = append(h.unchecked, NewUnchecked(report.UncheckedKindUDP, subject, report.UncheckedUDPNotProbeable, p.service))
		}
	}
}

// portRow admits one open|filtered or UDP row, counting those past the cap.
func (h *nmapHostState) portRow() bool {
	h.portRows++
	if h.portRows > MaxNmapPorts {
		h.omittedPortRows++
		return false
	}
	return true
}

func joinDetail(a, b string) string {
	if b == "" {
		return a
	}
	return a + "; " + b
}

func (h *nmapHostState) finish() NmapHost {
	out := NmapHost{Addr: h.addr, Label: h.label, Ports: h.ports}
	if out.Label == "" {
		out.Label = h.addr.String()
	}
	out.Names = append(append([]string(nil), h.userNames...), h.ptrNames...)
	if h.omitted > 0 {
		h.unchecked = append(h.unchecked, NewUnchecked(report.UncheckedKindSocket, h.addr.String(), report.UncheckedTruncated, omittedDetail(h.omitted)))
	}
	if h.omittedPortRows > 0 {
		h.unchecked = append(h.unchecked, NewUnchecked(report.UncheckedKindSocket, h.addr.String(), report.UncheckedTruncated, omittedDetail(h.omittedPortRows)+" open|filtered or UDP ports"))
	}
	if h.omittedHostnames > 0 {
		h.unchecked = append(h.unchecked, NewUnchecked(report.UncheckedKindName, h.addr.String(), report.UncheckedTruncated, omittedDetail(h.omittedHostnames)+" hostnames"))
	}
	return out
}
