// SPDX-License-Identifier: Apache-2.0
package catalog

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

const (
	SupportedTLS          SupportedProtocol = "tls"
	SupportedSSH          SupportedProtocol = "ssh"
	SupportedSMTPSTARTTLS SupportedProtocol = "smtp-starttls"
	SupportedIMAPSTARTTLS SupportedProtocol = "imap-starttls"
)

var CoverageSources = []CoverageSource{
	SourceProcNetTCP, SourceProcNetUDP, SourceSniffTCP, SourceProcessMap, SourceNetNS, SourceCaddyfile,
	SourceCaddyJSON, SourceNginx, SourcePostfix, SourceCertificateSANs, SourceHostname, SourceDPKG,
	SourcePacman, SourceSSHHostkeysPub, SourceSSHdConfig, SourceWireGuardConfig, SourceGnuPGKeyring,
	SourceLetsEncrypt, SourceSSLPrivate, SourceCaddyData, SourceNmapXML,
}

var SkippedReasons = []SkippedReason{
	CoverageRootRequired, CoverageUnsupportedPlatform, CoverageUnsupportedPackageManager,
	CoverageNotPresent, CoverageDisabledByFlag, CoverageForeignKeyring,
}

var SupportedProtocols = []SupportedProtocol{SupportedTLS, SupportedSSH, SupportedSMTPSTARTTLS, SupportedIMAPSTARTTLS}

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
	CoveragePhase3                    CoverageReason    = "phase_3"
	CoverageRootRequired              SkippedReason     = "root_required"
	CoverageUnsupportedPlatform       SkippedReason     = "unsupported_platform"
	CoverageUnsupportedPackageManager SkippedReason     = "unsupported_package_manager"
	CoverageNotPresent                SkippedReason     = "not_present"
	CoverageDisabledByFlag            SkippedReason     = "disabled_by_flag"
	CoverageForeignKeyring            SkippedReason     = "foreign_keyring"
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
	{ProtocolDNSSEC, []int{}, TransportDNS, CoveragePhase3},
	{ProtocolDKIM, []int{}, TransportDNS, CoveragePhase3},
	{ProtocolHAProxyConfig, []int{}, TransportFile, CoverageNoTool},
}
