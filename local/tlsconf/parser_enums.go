// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"errors"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

type NginxDirective string
type NginxKeyword string
type ApacheDirective string
type ApacheKeyword string
type HAProxyDirective string
type HAProxyKeyword string
type OpenSSLDirective string
type OpenSSLKeyword string
type OpenSSLNonGradingKey string
type PostfixDirective string
type PostfixDaemon string
type PostfixSecurityLevel string
type PostfixKeyword string
type DovecotDirective string
type DovecotTLSState string
type DovecotBlock string
type DovecotProtocol string

const (
	NginxInclude               NginxDirective = "include"
	NginxSSLProtocols          NginxDirective = "ssl_protocols"
	NginxSSLECDHCurve          NginxDirective = "ssl_ecdh_curve"
	NginxSSLConfCommand        NginxDirective = "ssl_conf_command"
	NginxSSLCertificate        NginxDirective = "ssl_certificate"
	NginxSSLDHParam            NginxDirective = "ssl_dhparam"
	NginxSSLCertificateKey     NginxDirective = "ssl_certificate_key"
	NginxSSLPasswordFile       NginxDirective = "ssl_password_file"
	NginxSSLSessionCache       NginxDirective = "ssl_session_cache"
	NginxSSLSessionTimeout     NginxDirective = "ssl_session_timeout"
	NginxSSLSessionTickets     NginxDirective = "ssl_session_tickets"
	NginxSSLSessionTicketKey   NginxDirective = "ssl_session_ticket_key"
	NginxSSLPreferCiphers      NginxDirective = "ssl_prefer_server_ciphers"
	NginxSSLCiphers            NginxDirective = "ssl_ciphers"
	NginxSSLStapling           NginxDirective = "ssl_stapling"
	NginxSSLStaplingVerify     NginxDirective = "ssl_stapling_verify"
	NginxSSLTrustedCert        NginxDirective = "ssl_trusted_certificate"
	NginxSSLClientCert         NginxDirective = "ssl_client_certificate"
	NginxSSLVerifyClient       NginxDirective = "ssl_verify_client"
	NginxSSLVerifyDepth        NginxDirective = "ssl_verify_depth"
	NginxSSLCrl                NginxDirective = "ssl_crl"
	NginxSSLOCSP               NginxDirective = "ssl_ocsp"
	NginxSSLBufferSize         NginxDirective = "ssl_buffer_size"
	NginxSSLEarlyData          NginxDirective = "ssl_early_data"
	NginxSSLRejectHandshake    NginxDirective = "ssl_reject_handshake"
	NginxSSLEngine             NginxDirective = "ssl_engine"
	NginxSSLHandshakeTimeout   NginxDirective = "ssl_handshake_timeout"
	NginxSSLPreread            NginxDirective = "ssl_preread"
	NginxProxySSL              NginxDirective = "proxy_ssl_protocols"
	NginxGRPCSSL               NginxDirective = "grpc_ssl_protocols"
	NginxUWSGITLS              NginxDirective = "uwsgi_ssl_protocols"
	NginxZoneSyncSSL           NginxDirective = "zone_sync_ssl"
	NginxListen                NginxDirective = "listen"
	NginxLegacySSL             NginxDirective = "ssl"
	NginxSSLDirectivePrefix    NginxDirective = "ssl_"
	NginxSSLStaplingPrefix     NginxDirective = "ssl_stapling_"
	NginxSSLOCSPPrefix         NginxDirective = "ssl_ocsp_"
	NginxProxySSLPrefix        NginxDirective = "proxy_ssl_"
	NginxGRPCSSLPrefix         NginxDirective = "grpc_ssl_"
	NginxUWSGITLSPrefix        NginxDirective = "uwsgi_ssl_"
	NginxZoneSyncSSLPrefix     NginxDirective = "zone_sync_ssl_"
	NginxBlockHTTP             NginxKeyword   = "http"
	NginxBlockStream           NginxKeyword   = "stream"
	NginxBlockMail             NginxKeyword   = "mail"
	NginxBlockServer           NginxKeyword   = "server"
	NginxListenerTLS           NginxKeyword   = "ssl"
	NginxListenerQUIC          NginxKeyword   = "quic"
	NginxValueOn               NginxKeyword   = "on"
	NginxValueOff              NginxKeyword   = "off"
	NginxValueAuto             NginxKeyword   = "auto"
	NginxCommandGroups         NginxKeyword   = "Groups"
	NginxCommandCurves         NginxKeyword   = "Curves"
	NginxCommandMinProtocol    NginxKeyword   = "MinProtocol"
	NginxCommandProtocol       NginxKeyword   = "Protocol"
	NginxCommandECDHParameters NginxKeyword   = "ECDHParameters"
	NginxCommandCiphersuites   NginxKeyword   = "Ciphersuites"

	ApacheInclude               ApacheDirective = "include"
	ApacheIncludeOptional       ApacheDirective = "IncludeOptional"
	ApacheServerRoot            ApacheDirective = "ServerRoot"
	ApacheSSLProtocol           ApacheDirective = "SSLProtocol"
	ApacheSSLOpenSSLConfCmd     ApacheDirective = "SSLOpenSSLConfCmd"
	ApacheSSLCertificateFile    ApacheDirective = "SSLCertificateFile"
	ApacheSSLEngine             ApacheDirective = "SSLEngine"
	ApacheSSLCertificateKey     ApacheDirective = "SSLCertificateKeyFile"
	ApacheSSLCipherSuite        ApacheDirective = "SSLCipherSuite"
	ApacheSSLUseStapling        ApacheDirective = "SSLUseStapling"
	ApacheSSLStaplingCache      ApacheDirective = "SSLStaplingCache"
	ApacheSSLVerifyClient       ApacheDirective = "SSLVerifyClient"
	ApacheSSLVerifyDepth        ApacheDirective = "SSLVerifyDepth"
	ApacheSSLSessionCache       ApacheDirective = "SSLSessionCache"
	ApacheSSLCertificateChain   ApacheDirective = "SSLCertificateChainFile"
	ApacheSSLOptions            ApacheDirective = "SSLOptions"
	ApacheSSLHonorCipherOrder   ApacheDirective = "SSLHonorCipherOrder"
	ApacheSSLCompression        ApacheDirective = "SSLCompression"
	ApacheSSLSessionTickets     ApacheDirective = "SSLSessionTickets"
	ApacheSSLSessionTicketKey   ApacheDirective = "SSLSessionTicketKeyFile"
	ApacheTagVirtualHost        ApacheKeyword   = "VirtualHost"
	ApacheTagIfModule           ApacheKeyword   = "IfModule"
	ApacheTagIfDefine           ApacheKeyword   = "IfDefine"
	ApacheTagIfVersion          ApacheKeyword   = "IfVersion"
	ApacheTagIfFile             ApacheKeyword   = "IfFile"
	ApacheTagIfDirective        ApacheKeyword   = "IfDirective"
	ApacheTagIfSection          ApacheKeyword   = "IfSection"
	ApacheTagDirectory          ApacheKeyword   = "Directory"
	ApacheTagDirectoryMatch     ApacheKeyword   = "DirectoryMatch"
	ApacheTagLocation           ApacheKeyword   = "Location"
	ApacheTagLocationMatch      ApacheKeyword   = "LocationMatch"
	ApacheTagFiles              ApacheKeyword   = "Files"
	ApacheTagFilesMatch         ApacheKeyword   = "FilesMatch"
	ApacheTagProxy              ApacheKeyword   = "Proxy"
	ApacheTagProxyMatch         ApacheKeyword   = "ProxyMatch"
	ApacheModuleModSSL          ApacheKeyword   = "mod_ssl.c"
	ApacheModuleSSLModule       ApacheKeyword   = "ssl_module"
	ApacheModuleModSSLBare      ApacheKeyword   = "mod_ssl"
	ApacheProtocolAll           ApacheKeyword   = "all"
	ApacheProtocolSSLv2         ApacheKeyword   = "sslv2"
	ApacheProtocolSSLv3         ApacheKeyword   = "sslv3"
	ApacheValueOn               ApacheKeyword   = "on"
	ApacheValueOff              ApacheKeyword   = "off"
	ApacheCommandGroups         ApacheKeyword   = "Groups"
	ApacheCommandCurves         ApacheKeyword   = "Curves"
	ApacheCommandMinProtocol    ApacheKeyword   = "MinProtocol"
	ApacheCommandDHParameters   ApacheKeyword   = "DHParameters"
	ApacheCommandProtocol       ApacheKeyword   = "Protocol"
	ApacheCommandCiphersuites   ApacheKeyword   = "Ciphersuites"
	ApacheCommandECDHParameters ApacheKeyword   = "ECDHParameters"
	ApacheCommandOptions        ApacheKeyword   = "Options"

	HAProxyBind                    HAProxyDirective = "bind"
	HAProxyUnsupportedInclude      HAProxyDirective = "include"
	HAProxySSLDefaultBindCurves    HAProxyDirective = "ssl-default-bind-curves"
	HAProxySSLDefaultBindOptions   HAProxyDirective = "ssl-default-bind-options"
	HAProxySSLDefaultCiphersuites  HAProxyDirective = "ssl-default-bind-ciphersuites"
	HAProxySSLMinVer               HAProxyDirective = "ssl-min-ver"
	HAProxySSLMaxVer               HAProxyDirective = "ssl-max-ver"
	HAProxyCRTBase                 HAProxyDirective = "crt-base"
	HAProxyCABase                  HAProxyDirective = "ca-base"
	HAProxyCAFile                  HAProxyDirective = "ca-file"
	HAProxyDHParamFile             HAProxyDirective = "ssl-dh-param-file"
	HAProxySSLDefaultBindCiphers   HAProxyDirective = "ssl-default-bind-ciphers"
	HAProxySSLDefaultServerOptions HAProxyDirective = "ssl-default-server-options"
	HAProxySSLDefaultServerCiphers HAProxyDirective = "ssl-default-server-ciphers"
	HAProxySectionGlobal           HAProxyKeyword   = "global"
	HAProxySectionDefaults         HAProxyKeyword   = "defaults"
	HAProxySectionFrontend         HAProxyKeyword   = "frontend"
	HAProxySectionListen           HAProxyKeyword   = "listen"
	HAProxySectionBackend          HAProxyKeyword   = "backend"
	HAProxyConditionalIf           HAProxyKeyword   = ".if"
	HAProxyConditionalElseIf       HAProxyKeyword   = ".elif"
	HAProxyConditionalElse         HAProxyKeyword   = ".else"
	HAProxyConditionalEndIf        HAProxyKeyword   = ".endif"
	HAProxyKeywordBind             HAProxyKeyword   = "bind"
	HAProxyKeywordCRT              HAProxyKeyword   = "CRT"
	HAProxyKeywordCRTList          HAProxyKeyword   = "crt-list"
	HAProxyKeywordSSL              HAProxyKeyword   = "ssl"
	HAProxyKeywordCurves           HAProxyKeyword   = "curves"
	HAProxyKeywordGroups           HAProxyKeyword   = "Groups"
	HAProxyKeywordTLSCurves        HAProxyKeyword   = "Curves"
	HAProxyKeywordMinProtocol      HAProxyKeyword   = "MinProtocol"

	OpenSSLOpensslConf               OpenSSLDirective     = "openssl_conf"
	OpenSSLSSLConf                   OpenSSLDirective     = "ssl_conf"
	OpenSSLSystemDefault             OpenSSLDirective     = "system_default"
	OpenSSLInclude                   OpenSSLDirective     = ".include"
	OpenSSLMinProtocol               OpenSSLDirective     = "MinProtocol"
	OpenSSLMaxProtocol               OpenSSLDirective     = "MaxProtocol"
	OpenSSLProtocol                  OpenSSLDirective     = "Protocol"
	OpenSSLProtocolAll               OpenSSLNonGradingKey = "ALL"
	OpenSSLProtocolNone              OpenSSLNonGradingKey = "-ALL"
	OpenSSLGroups                    OpenSSLDirective     = "Groups"
	OpenSSLCurves                    OpenSSLDirective     = "Curves"
	OpenSSLDHParameters              OpenSSLDirective     = "DHParameters"
	OpenSSLCipherString              OpenSSLDirective     = "CipherString"
	OpenSSLCiphersuites              OpenSSLDirective     = "Ciphersuites"
	OpenSSLTLSMinProtocol            OpenSSLDirective     = "tls.minprotocol"
	OpenSSLTLSMaxProtocol            OpenSSLDirective     = "tls.maxprotocol"
	OpenSSLSectionKeywordTLS         OpenSSLKeyword       = "tls."
	OpenSSLDTLSMinProtocol           OpenSSLNonGradingKey = "DTLS.MinProtocol"
	OpenSSLDTLSMaxProtocol           OpenSSLNonGradingKey = "DTLS.MaxProtocol"
	OpenSSLSignatureAlgorithms       OpenSSLNonGradingKey = "SignatureAlgorithms"
	OpenSSLClientSignatureAlgorithms OpenSSLNonGradingKey = "ClientSignatureAlgorithms"
	OpenSSLOptions                   OpenSSLNonGradingKey = "Options"
	OpenSSLVerifyMode                OpenSSLNonGradingKey = "VerifyMode"
	OpenSSLCertificate               OpenSSLNonGradingKey = "Certificate"
	OpenSSLPrivateKey                OpenSSLNonGradingKey = "PrivateKey"
	OpenSSLChainCAFile               OpenSSLNonGradingKey = "ChainCAFile"
	OpenSSLDTLSPrefix                OpenSSLNonGradingKey = "DTLS."

	PostfixSMTPDTLSProtocols          PostfixDirective = "smtpd_tls_protocols"
	PostfixSMTPDMandatoryTLSProtocols PostfixDirective = "smtpd_tls_mandatory_protocols"
	PostfixSMTPDTLSEECDHGrade         PostfixDirective = "smtpd_tls_eecdh_grade"
	PostfixTLSEECDHAutoCurves         PostfixDirective = "tls_eecdh_auto_curves"
	PostfixSMTPDTLSCertFile           PostfixDirective = "smtpd_tls_cert_file"
	PostfixSMTPDTLSDH1024ParamFile    PostfixDirective = "smtpd_tls_dh1024_param_file"
	PostfixSMTPClientTLSProtocols     PostfixDirective = "smtp_tls_protocols"
	PostfixSMTPClientMandatoryTLS     PostfixDirective = "smtp_tls_mandatory_protocols"
	PostfixSMTPClientCertFile         PostfixDirective = "smtp_tls_cert_file"
	PostfixSMTPDSecurityLevel         PostfixDirective = "smtpd_tls_security_level"
	PostfixSMTPClientSecurityLevel    PostfixDirective = "smtp_tls_security_level"
	PostfixCompatibilityLevel         PostfixDirective = "compatibility_level"
	PostfixSMTPDWrapperMode           PostfixDirective = "smtpd_tls_wrappermode"
	PostfixSMTPDUseTLS                PostfixDirective = "smtpd_use_tls"
	PostfixSMTPDEnforceTLS            PostfixDirective = "smtpd_enforce_tls"
	PostfixSMTPUseTLS                 PostfixDirective = "smtp_use_tls"
	PostfixSMTPEnforceTLS             PostfixDirective = "smtp_enforce_tls"
	PostfixTLSFFDHEAutoGroups         PostfixDirective = "tls_ffdhe_auto_groups"

	PostfixDaemonSMTP  PostfixDaemon = "smtp"
	PostfixDaemonSMTPD PostfixDaemon = "smtpd"

	PostfixValueYes         PostfixKeyword = "yes"
	PostfixValueNo          PostfixKeyword = "no"
	PostfixValueAuto        PostfixKeyword = "auto"
	PostfixGradeStrong      PostfixKeyword = "strong"
	PostfixGradeUltra       PostfixKeyword = "ultra"
	PostfixServiceInet      PostfixKeyword = "inet"
	PostfixServiceUnix      PostfixKeyword = "unix"
	PostfixServicePass      PostfixKeyword = "pass"
	PostfixServiceUnixDgram PostfixKeyword = "unix-dgram"

	PostfixSecurityNone        PostfixSecurityLevel = ""
	PostfixSecurityMay         PostfixSecurityLevel = "may"
	PostfixSecurityEncrypt     PostfixSecurityLevel = "encrypt"
	PostfixSecurityVerify      PostfixSecurityLevel = "verify"
	PostfixSecuritySecure      PostfixSecurityLevel = "secure"
	PostfixSecurityDANE        PostfixSecurityLevel = "dane"
	PostfixSecurityFingerprint PostfixSecurityLevel = "fingerprint"

	DovecotInclude           DovecotDirective = "!include"
	DovecotIncludeTry        DovecotDirective = "!include_try"
	DovecotSSL               DovecotDirective = "ssl"
	DovecotSSLMinProtocol    DovecotDirective = "ssl_min_protocol"
	DovecotSSLCurveList      DovecotDirective = "ssl_curve_list"
	DovecotSSLCert           DovecotDirective = "ssl_cert"
	DovecotSSLServerCertFile DovecotDirective = "ssl_server_cert_file"
	DovecotSSLDH             DovecotDirective = "ssl_dh"
	DovecotSSLServerDHFile   DovecotDirective = "ssl_server_dh_file"
	DovecotTLSDisabled       DovecotTLSState  = "no"
	DovecotTLSEnabled        DovecotTLSState  = "yes"
	DovecotTLSRequired       DovecotTLSState  = "required"
	DovecotBlockProtocol     DovecotBlock     = "protocol"
	DovecotBlockLocal        DovecotBlock     = "local"
	DovecotBlockRemote       DovecotBlock     = "remote"
	DovecotBlockLocalName    DovecotBlock     = "local_name"
	DovecotBlockInetListener DovecotBlock     = "inet_listener"
	DovecotProtocolSSLv3     DovecotProtocol  = "sslv3"
)

func ParseNginxDirective(raw string) (NginxDirective, error) {
	return parseTypedExact(raw, []NginxDirective{NginxInclude, NginxSSLProtocols, NginxSSLECDHCurve, NginxSSLConfCommand, NginxSSLCertificate, NginxSSLDHParam, NginxSSLCertificateKey, NginxSSLPasswordFile, NginxSSLSessionCache, NginxSSLSessionTimeout, NginxSSLSessionTickets, NginxSSLSessionTicketKey, NginxSSLPreferCiphers, NginxSSLCiphers, NginxSSLStapling, NginxSSLStaplingVerify, NginxSSLTrustedCert, NginxSSLClientCert, NginxSSLVerifyClient, NginxSSLVerifyDepth, NginxSSLCrl, NginxSSLOCSP, NginxSSLBufferSize, NginxSSLEarlyData, NginxSSLRejectHandshake, NginxSSLEngine, NginxSSLHandshakeTimeout, NginxSSLPreread, NginxProxySSL, NginxGRPCSSL, NginxUWSGITLS, NginxZoneSyncSSL, NginxListen, NginxLegacySSL})
}
func ParseNginxKeyword(raw string) (NginxKeyword, error) {
	return parseTypedExact(raw, []NginxKeyword{NginxBlockHTTP, NginxBlockStream, NginxBlockMail, NginxBlockServer, NginxListenerTLS, NginxListenerQUIC, NginxValueAuto, NginxValueOn, NginxValueOff, NginxCommandGroups, NginxCommandCurves, NginxCommandMinProtocol, NginxCommandProtocol, NginxCommandECDHParameters, NginxCommandCiphersuites})
}
func ParseApacheDirective(raw string) (ApacheDirective, error) {
	return parseTyped(raw, []ApacheDirective{ApacheInclude, ApacheIncludeOptional, ApacheServerRoot, ApacheSSLProtocol, ApacheSSLOpenSSLConfCmd, ApacheSSLCertificateFile, ApacheSSLEngine, ApacheSSLCertificateKey, ApacheSSLCipherSuite, ApacheSSLUseStapling, ApacheSSLStaplingCache, ApacheSSLVerifyClient, ApacheSSLVerifyDepth, ApacheSSLSessionCache, ApacheSSLCertificateChain, ApacheSSLOptions, ApacheSSLHonorCipherOrder, ApacheSSLCompression, ApacheSSLSessionTickets, ApacheSSLSessionTicketKey})
}
func ParseApacheKeyword(raw string) (ApacheKeyword, error) {
	return parseTyped(raw, []ApacheKeyword{ApacheTagVirtualHost, ApacheTagIfModule, ApacheTagIfDefine, ApacheTagIfVersion, ApacheTagIfFile, ApacheTagIfDirective, ApacheTagIfSection, ApacheTagDirectory, ApacheTagDirectoryMatch, ApacheTagLocation, ApacheTagLocationMatch, ApacheTagFiles, ApacheTagFilesMatch, ApacheTagProxy, ApacheTagProxyMatch, ApacheModuleModSSL, ApacheModuleSSLModule, ApacheModuleModSSLBare, ApacheProtocolAll, ApacheProtocolSSLv2, ApacheProtocolSSLv3, ApacheValueOn, ApacheValueOff, ApacheCommandGroups, ApacheCommandCurves, ApacheCommandMinProtocol, ApacheCommandDHParameters, ApacheCommandProtocol, ApacheCommandCiphersuites, ApacheCommandECDHParameters, ApacheCommandOptions})
}
func ParseHAProxyDirective(raw string) (HAProxyDirective, error) {
	return parseTyped(raw, []HAProxyDirective{HAProxyBind, HAProxySSLDefaultBindCurves, HAProxySSLDefaultBindOptions, HAProxySSLDefaultCiphersuites, HAProxySSLMinVer, HAProxySSLMaxVer, HAProxyCRTBase, HAProxyCABase, HAProxyCAFile, HAProxyDHParamFile, HAProxySSLDefaultBindCiphers, HAProxySSLDefaultServerOptions, HAProxySSLDefaultServerCiphers})
}
func ParseHAProxyKeyword(raw string) (HAProxyKeyword, error) {
	return parseTyped(raw, []HAProxyKeyword{HAProxySectionGlobal, HAProxySectionDefaults, HAProxySectionFrontend, HAProxySectionListen, HAProxySectionBackend, HAProxyConditionalIf, HAProxyConditionalElseIf, HAProxyConditionalElse, HAProxyConditionalEndIf, HAProxyKeywordBind, HAProxyKeywordCRT, HAProxyKeywordCRTList, HAProxyKeywordSSL, HAProxyKeywordCurves, HAProxyKeywordGroups, HAProxyKeywordTLSCurves, HAProxyKeywordMinProtocol})
}
func ParseOpenSSLDirective(raw string) (OpenSSLDirective, error) {
	return parseTyped(raw, []OpenSSLDirective{OpenSSLOpensslConf, OpenSSLSSLConf, OpenSSLSystemDefault, OpenSSLInclude, OpenSSLMinProtocol, OpenSSLMaxProtocol, OpenSSLProtocol, OpenSSLGroups, OpenSSLCurves, OpenSSLDHParameters, OpenSSLCipherString, OpenSSLCiphersuites, OpenSSLTLSMinProtocol, OpenSSLTLSMaxProtocol})
}
func ParseOpenSSLKeyword(raw string) (OpenSSLKeyword, error) {
	return parseTyped(raw, []OpenSSLKeyword{OpenSSLSectionKeywordTLS})
}

// ParsePostfixDirective matches a parameter name exactly: Postfix parameter
// names are case-sensitive, so a differently cased name is not the parameter.
func ParsePostfixDirective(raw string) (PostfixDirective, error) {
	return parseTypedExact(raw, []PostfixDirective{
		PostfixSMTPDTLSProtocols, PostfixSMTPDMandatoryTLSProtocols, PostfixSMTPDTLSEECDHGrade,
		PostfixTLSEECDHAutoCurves, PostfixSMTPDTLSCertFile, PostfixSMTPDTLSDH1024ParamFile,
		PostfixSMTPClientTLSProtocols, PostfixSMTPClientMandatoryTLS,
		PostfixSMTPClientCertFile, PostfixSMTPDSecurityLevel, PostfixSMTPClientSecurityLevel, PostfixCompatibilityLevel,
		PostfixSMTPDWrapperMode, PostfixSMTPDUseTLS, PostfixSMTPDEnforceTLS, PostfixSMTPUseTLS, PostfixSMTPEnforceTLS,
		PostfixTLSFFDHEAutoGroups,
	})
}

func ParseDovecotDirective(raw string) (DovecotDirective, error) {
	return parseTyped(strings.ToLower(raw), []DovecotDirective{
		DovecotInclude, DovecotIncludeTry, DovecotSSL, DovecotSSLMinProtocol,
		DovecotSSLCurveList, DovecotSSLCert, DovecotSSLServerCertFile, DovecotSSLDH, DovecotSSLServerDHFile,
	})
}

// ParseDovecotBlock names the block keyword that opens a Dovecot section.
func ParseDovecotBlock(raw string) (DovecotBlock, error) {
	return parseTypedExact(raw, []DovecotBlock{DovecotBlockProtocol, DovecotBlockLocal, DovecotBlockRemote, DovecotBlockLocalName, DovecotBlockInetListener})
}

func ParseDovecotProtocol(raw string) (DovecotProtocol, error) {
	return parseTyped(raw, []DovecotProtocol{DovecotProtocolSSLv3})
}

func ParseDovecotTLSState(raw string) (DovecotTLSState, error) {
	return parseTyped(strings.ToLower(raw), []DovecotTLSState{DovecotTLSDisabled, DovecotTLSEnabled, DovecotTLSRequired})
}

func ParsePostfixSecurityLevel(raw string) (PostfixSecurityLevel, error) {
	if prelude, err := catalog.ParsePrelude(raw); err == nil && prelude == catalog.PreludeNone {
		return PostfixSecurityNone, nil
	}
	return parseTyped(strings.ToLower(raw), []PostfixSecurityLevel{
		PostfixSecurityMay, PostfixSecurityEncrypt, PostfixSecurityVerify,
		PostfixSecuritySecure, PostfixSecurityDANE, PostfixSecurityFingerprint,
	})
}

func isOpenSSLNonGradingKey(raw string) bool {
	_, err := parseTyped(raw, []OpenSSLNonGradingKey{OpenSSLDTLSMinProtocol, OpenSSLDTLSMaxProtocol, OpenSSLSignatureAlgorithms, OpenSSLClientSignatureAlgorithms, OpenSSLOptions, OpenSSLVerifyMode, OpenSSLCertificate, OpenSSLPrivateKey, OpenSSLChainCAFile})
	return err == nil || strings.HasPrefix(strings.ToLower(raw), strings.ToLower(string(OpenSSLDTLSPrefix)))
}

func isNonGradingDirective(software Software, raw string) bool {
	switch software {
	case SoftwareNginx:
		if strings.HasPrefix(raw, string(NginxSSLStaplingPrefix)) || strings.HasPrefix(raw, string(NginxSSLOCSPPrefix)) {
			return true
		}
		directive, err := ParseNginxDirective(raw)
		if err != nil {
			return strings.HasPrefix(raw, string(NginxProxySSLPrefix)) || strings.HasPrefix(raw, string(NginxGRPCSSLPrefix)) || strings.HasPrefix(raw, string(NginxUWSGITLSPrefix)) || strings.HasPrefix(raw, string(NginxZoneSyncSSLPrefix))
		}
		switch directive {
		case NginxSSLCertificateKey, NginxSSLPasswordFile, NginxSSLSessionCache, NginxSSLSessionTimeout, NginxSSLSessionTickets, NginxSSLSessionTicketKey, NginxSSLPreferCiphers, NginxSSLCiphers, NginxSSLStapling, NginxSSLStaplingVerify, NginxSSLTrustedCert, NginxSSLClientCert, NginxSSLVerifyClient, NginxSSLVerifyDepth, NginxSSLCrl, NginxSSLOCSP, NginxSSLBufferSize, NginxSSLEarlyData, NginxSSLRejectHandshake, NginxSSLEngine, NginxSSLHandshakeTimeout, NginxSSLPreread, NginxProxySSL, NginxGRPCSSL, NginxUWSGITLS, NginxZoneSyncSSL:
			return true
		}
	case SoftwareApache:
		directive, err := ParseApacheDirective(raw)
		if err != nil {
			return false
		}
		switch directive {
		case ApacheSSLEngine, ApacheSSLCertificateKey, ApacheSSLCipherSuite, ApacheSSLUseStapling, ApacheSSLStaplingCache, ApacheSSLVerifyClient, ApacheSSLVerifyDepth, ApacheSSLSessionCache, ApacheSSLCertificateChain, ApacheSSLOptions, ApacheSSLHonorCipherOrder, ApacheSSLCompression, ApacheSSLSessionTickets, ApacheSSLSessionTicketKey:
			return true
		}
	case SoftwareHAProxy:
		directive, err := ParseHAProxyDirective(raw)
		if err != nil {
			return false
		}
		switch directive {
		case HAProxySSLDefaultBindCiphers, HAProxySSLDefaultCiphersuites, HAProxySSLDefaultServerOptions, HAProxySSLDefaultServerCiphers:
			return true
		}
	}
	return false
}

func parseTyped[T ~string](raw string, values []T) (T, error) {
	for _, value := range values {
		if strings.EqualFold(raw, string(value)) {
			return value, nil
		}
	}
	var zero T
	return zero, errors.New("unknown configuration directive or keyword")
}

func parseTypedExact[T ~string](raw string, values []T) (T, error) {
	for _, value := range values {
		if raw == string(value) {
			return value, nil
		}
	}
	var zero T
	return zero, errors.New("unknown configuration directive or keyword")
}

func CanonicalKeyword(raw string, software Software) string {
	var canonical strings.Builder
	for _, char := range raw {
		if char == '\\' || char == '\'' || char == '"' {
			continue
		}
		canonical.WriteRune(char)
	}
	value := canonical.String()
	if software != SoftwareNginx && software != SoftwarePostfix {
		return strings.ToLower(value)
	}
	return value
}

func (v *NginxDirective) UnmarshalText(data []byte) error {
	parsed, err := ParseNginxDirective(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *NginxKeyword) UnmarshalText(data []byte) error {
	parsed, err := ParseNginxKeyword(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *ApacheDirective) UnmarshalText(data []byte) error {
	parsed, err := ParseApacheDirective(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *ApacheKeyword) UnmarshalText(data []byte) error {
	parsed, err := ParseApacheKeyword(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *HAProxyDirective) UnmarshalText(data []byte) error {
	parsed, err := ParseHAProxyDirective(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *HAProxyKeyword) UnmarshalText(data []byte) error {
	parsed, err := ParseHAProxyKeyword(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *OpenSSLDirective) UnmarshalText(data []byte) error {
	parsed, err := ParseOpenSSLDirective(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *OpenSSLKeyword) UnmarshalText(data []byte) error {
	parsed, err := ParseOpenSSLKeyword(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *PostfixDirective) UnmarshalText(data []byte) error {
	parsed, err := ParsePostfixDirective(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *DovecotDirective) UnmarshalText(data []byte) error {
	parsed, err := ParseDovecotDirective(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *DovecotBlock) UnmarshalText(data []byte) error {
	parsed, err := ParseDovecotBlock(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *DovecotProtocol) UnmarshalText(data []byte) error {
	parsed, err := ParseDovecotProtocol(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *DovecotTLSState) UnmarshalText(data []byte) error {
	parsed, err := ParseDovecotTLSState(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *PostfixDaemon) UnmarshalText(data []byte) error {
	parsed, err := parseTyped(string(data), []PostfixDaemon{PostfixDaemonSMTP, PostfixDaemonSMTPD})
	if err == nil {
		*v = parsed
	}
	return err
}
func (v *PostfixSecurityLevel) UnmarshalText(data []byte) error {
	parsed, err := ParsePostfixSecurityLevel(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}

func parseSoftwareDirective(raw string, software Software) (Directive, error) {
	switch software {
	case SoftwareNginx:
		value, err := ParseNginxDirective(raw)
		return Directive(value), err
	case SoftwareApache:
		value, err := ParseApacheDirective(raw)
		if err == nil {
			return Directive(value), nil
		}
		return "", err
	case SoftwareHAProxy:
		value, err := ParseHAProxyDirective(raw)
		if err == nil {
			return Directive(value), nil
		}
		return "", err
	case SoftwareOpenSSL:
		value, err := ParseOpenSSLDirective(raw)
		return Directive(value), err
	case SoftwarePostfix:
		value, err := ParsePostfixDirective(raw)
		return Directive(value), err
	case SoftwareDovecot:
		value, err := ParseDovecotDirective(raw)
		return Directive(value), err
	default:
		value, ok := ParseDirective(raw)
		if !ok {
			return "", errors.New("unknown TLS configuration directive")
		}
		return value, nil
	}
}

func isHAProxyVersionToggle(option HAProxyOption) bool {
	switch option {
	case HAProxyNoSSLv3, HAProxyNoTLSv10, HAProxyNoTLSv11, HAProxyNoTLSv12, HAProxyNoTLSv13,
		HAProxyForceSSLv3, HAProxyForceTLSv10, HAProxyForceTLSv11, HAProxyForceTLSv12, HAProxyForceTLSv13:
		return true
	default:
		return false
	}
}
