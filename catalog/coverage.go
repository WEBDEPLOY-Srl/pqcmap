// SPDX-License-Identifier: Apache-2.0

package catalog

import "fmt"

type CoverageProtocol string
type CoverageTransport string
type CoverageReason string
type CoverageSource string
type SkippedReason string
type SupportedProtocol string

const (
	SourceProcNetTCP      CoverageSource = "proc-net-tcp"
	SourceProcNetUDP      CoverageSource = "proc-net-udp"
	SourceSniffTCP        CoverageSource = "sniff-tcp"
	SourceProcessMap      CoverageSource = "process-map"
	SourceNetNS           CoverageSource = "netns"
	SourceNmapXML         CoverageSource = "nmap-xml"
	SourceCaddyfile       CoverageSource = "caddyfile"
	SourceCaddyJSON       CoverageSource = "caddy-json"
	SourceNginx           CoverageSource = "nginx"
	SourcePostfix         CoverageSource = "postfix"
	SourceCertificateSANs CoverageSource = "certificate-sans"
	SourceHostname        CoverageSource = "hostname"
	SourceDPKG            CoverageSource = "dpkg"
	SourcePacman          CoverageSource = "pacman"
	SourceSSHHostkeysPub  CoverageSource = "ssh-hostkeys-pub"
	SourceSSHdConfig      CoverageSource = "sshd-config"
	SourceWireGuardConfig CoverageSource = "wireguard-config"
	SourceGnuPGKeyring    CoverageSource = "gnupg-keyring"
	SourceLetsEncrypt     CoverageSource = "letsencrypt"
	SourceSSLPrivate      CoverageSource = "ssl-private"
	SourceCaddyData       CoverageSource = "caddy-data"
)

var CoverageSources = []CoverageSource{
	SourceProcNetTCP, SourceProcNetUDP, SourceSniffTCP, SourceProcessMap, SourceNetNS, SourceCaddyfile,
	SourceCaddyJSON, SourceNginx, SourcePostfix, SourceCertificateSANs, SourceHostname, SourceDPKG,
	SourcePacman, SourceSSHHostkeysPub, SourceSSHdConfig, SourceWireGuardConfig, SourceGnuPGKeyring,
	SourceLetsEncrypt, SourceSSLPrivate, SourceCaddyData, SourceNmapXML,
}

var SkippedReasons = []SkippedReason{
	CoverageRootRequired, CoverageUnsupportedPlatform, CoverageUnsupportedPackageManager,
	CoverageNotPresent, CoverageDisabledByFlag, CoverageForeignKeyring, CoverageParseError,
}

const (
	ProtocolLDAPS                     CoverageProtocol  = "ldaps"
	ProtocolMQTTTLS                   CoverageProtocol  = "mqtt-tls"
	ProtocolDNSOverTLS                CoverageProtocol  = "dns-over-tls"
	ProtocolPostgreSQLTLS             CoverageProtocol  = "postgresql-tls"
	ProtocolMySQLTLS                  CoverageProtocol  = "mysql-tls"
	ProtocolIPsecIKE                  CoverageProtocol  = "ipsec-ike"
	ProtocolOpenVPN                   CoverageProtocol  = "openvpn"
	ProtocolQUICHTTP3                 CoverageProtocol  = "quic-http3"
	ProtocolPOP3STLS                  CoverageProtocol  = "pop3-stls"
	ProtocolDNSSEC                    CoverageProtocol  = "dnssec"
	ProtocolDKIM                      CoverageProtocol  = "dkim"
	ProtocolHAProxyConfig             CoverageProtocol  = "haproxy-config"
	TransportTCP                      CoverageTransport = "tcp"
	TransportUDP                      CoverageTransport = "udp"
	TransportTCPUDP                   CoverageTransport = "tcp+udp"
	TransportDNS                      CoverageTransport = "dns"
	TransportFile                     CoverageTransport = "file"
	CoverageNoTool                    CoverageReason    = "no_tool"
	CoveragePlanned                   CoverageReason    = "planned"
	CoverageRootRequired              SkippedReason     = "root_required"
	CoverageUnsupportedPlatform       SkippedReason     = "unsupported_platform"
	CoverageUnsupportedPackageManager SkippedReason     = "unsupported_package_manager"
	CoverageNotPresent                SkippedReason     = "not_present"
	CoverageDisabledByFlag            SkippedReason     = "disabled_by_flag"
	CoverageForeignKeyring            SkippedReason     = "foreign_keyring"
	// CoverageParseError marks a source with at least one file larger than
	// the 1 MiB read bound; it is listed even when other files were read.
	CoverageParseError SkippedReason = "parse_error"
)

type Coverage struct {
	Protocol  CoverageProtocol  `json:"protocol"`
	Ports     []int             `json:"ports"`
	Transport CoverageTransport `json:"transport"`
	Reason    CoverageReason    `json:"reason"`
}
type CoverageManifest struct {
	ProtocolsNotSupported []Coverage `json:"protocolsNotSupported"`
}

var CoverageRows = []Coverage{
	{ProtocolLDAPS, []int{636}, TransportTCP, CoverageNoTool},
	{ProtocolMQTTTLS, []int{8883}, TransportTCP, CoverageNoTool},
	{ProtocolDNSOverTLS, []int{853}, TransportTCP, CoverageNoTool},
	{ProtocolPostgreSQLTLS, []int{5432}, TransportTCP, CoverageNoTool},
	{ProtocolMySQLTLS, []int{3306}, TransportTCP, CoverageNoTool},
	{ProtocolIPsecIKE, []int{500, 4500}, TransportUDP, CoverageNoTool},
	{ProtocolOpenVPN, []int{1194}, TransportTCPUDP, CoverageNoTool},
	{ProtocolQUICHTTP3, []int{443}, TransportUDP, CoverageNoTool},
	{ProtocolPOP3STLS, []int{110}, TransportTCP, CoverageNoTool},
	{ProtocolDNSSEC, []int{}, TransportDNS, CoveragePlanned},
	{ProtocolDKIM, []int{}, TransportDNS, CoveragePlanned},
	{ProtocolHAProxyConfig, []int{}, TransportFile, CoverageNoTool},
}

func parseCoverageEnum[T ~string](raw string, values []T) (T, error) {
	for _, value := range values {
		if raw == string(value) {
			return value, nil
		}
	}
	var zero T
	return zero, fmt.Errorf("unknown coverage value %q", raw)
}

// OpenGaps returns coverage rows not closed by a registered tool.
func OpenGaps() []Coverage {
	closed := make(map[CoverageProtocol]bool)
	for _, tool := range Default.Tools {
		for _, protocol := range tool.Closes {
			closed[protocol] = true
		}
	}
	var gaps []Coverage
	for _, row := range CoverageRows {
		if !closed[row.Protocol] {
			row.Ports = append([]int{}, row.Ports...)
			gaps = append(gaps, row)
		}
	}
	return gaps
}

// SupportedProtocols returns registered protocols in canonical ToolIDs order.
func SupportedProtocols() []SupportedProtocol {
	seen := make(map[SupportedProtocol]bool)
	var protocols []SupportedProtocol
	for _, toolID := range ToolIDs {
		protocol, ok := registeredSupportedProtocols[toolID]
		if ok && !seen[protocol] {
			seen[protocol] = true
			protocols = append(protocols, protocol)
		}
	}
	return protocols
}

// SupportedProtocolForScheme reports the protocol declared by a registered
// network tool for the scheme.
func SupportedProtocolForScheme(scheme Scheme) (SupportedProtocol, bool) {
	for _, tool := range Default.Tools {
		if tool.Detection.Scheme == scheme && tool.Kind != KindLocal && tool.SupportedProtocol != "" {
			return tool.SupportedProtocol, true
		}
	}
	return "", false
}

func supportedProtocolIdentifier(raw string) bool {
	if len(raw) < 2 || len(raw) > 40 || raw[0] < 'a' || raw[0] > 'z' {
		return false
	}
	for i := 1; i < len(raw); i++ {
		c := raw[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func ParseCoverageSource(raw string) (CoverageSource, error) {
	return parseCoverageEnum(raw, CoverageSources)
}
func (v *CoverageSource) UnmarshalText(data []byte) error {
	parsed, err := ParseCoverageSource(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseSkippedReason(raw string) (SkippedReason, error) {
	return parseCoverageEnum(raw, SkippedReasons)
}
func (v *SkippedReason) UnmarshalText(data []byte) error {
	parsed, err := ParseSkippedReason(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseSupportedProtocol(raw string) (SupportedProtocol, error) {
	if !supportedProtocolIdentifier(raw) {
		return "", fmt.Errorf("supported protocol %q does not match the catalog identifier pattern", raw)
	}
	for _, protocol := range SupportedProtocols() {
		if raw == string(protocol) {
			return protocol, nil
		}
	}
	return "", fmt.Errorf("unknown supported protocol %q", raw)
}
func (v *SupportedProtocol) UnmarshalText(data []byte) error {
	parsed, err := ParseSupportedProtocol(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseCoverageProtocol(raw string) (CoverageProtocol, error) {
	values := make([]CoverageProtocol, 0, len(CoverageRows))
	for _, row := range CoverageRows {
		values = append(values, row.Protocol)
	}
	return parseCoverageEnum(raw, values)
}
func (v *CoverageProtocol) UnmarshalText(data []byte) error {
	parsed, err := ParseCoverageProtocol(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseCoverageTransport(raw string) (CoverageTransport, error) {
	return parseCoverageEnum(raw, []CoverageTransport{TransportTCP, TransportUDP, TransportTCPUDP, TransportDNS, TransportFile})
}
func (v *CoverageTransport) UnmarshalText(data []byte) error {
	parsed, err := ParseCoverageTransport(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseCoverageReason(raw string) (CoverageReason, error) {
	return parseCoverageEnum(raw, []CoverageReason{CoverageNoTool, CoveragePlanned})
}
func (v *CoverageReason) UnmarshalText(data []byte) error {
	parsed, err := ParseCoverageReason(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
