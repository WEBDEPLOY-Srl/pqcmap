// SPDX-License-Identifier: Apache-2.0

// Package tlsconf defines the shared observation and grade family for TLS
// configuration parsers.
package tlsconf

import (
	"errors"
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"strings"
	"unicode/utf8"
)

type Software string
type Scope string
type ValueSource string
type Directive string
type DefaultBasis string
type Dimension string
type HAProxyOption string

const (
	SoftwareNginx                              Software      = "nginx"
	SoftwareApache                             Software      = "apache"
	SoftwareHAProxy                            Software      = "haproxy"
	SoftwareOpenSSL                            Software      = "openssl-cnf"
	SoftwarePostfix                            Software      = "postfix"
	SoftwareDovecot                            Software      = "dovecot"
	SoftwareOpenVPN                            Software      = "openvpn"
	SoftwareSSHClient                          Software      = "ssh-client"
	ScopeGlobal                                Scope         = "global"
	ScopeHTTP                                  Scope         = "http"
	ScopeStream                                Scope         = "stream"
	ScopeMail                                  Scope         = "mail"
	ScopeServer                                Scope         = "server"
	ScopeBind                                  Scope         = "bind"
	ScopeMandatory                             Scope         = "mandatory"
	ScopeClient                                Scope         = "client"
	ScopeSystemDefault                         Scope         = "system-default"
	ValueExplicit                              ValueSource   = "explicit"
	ValueDefault                               ValueSource   = "default"
	ValueSystemDefault                         ValueSource   = "system-default"
	DirectiveInclude                           Directive     = "include"
	DirectiveIncludeOptional                   Directive     = "IncludeOptional"
	DirectiveSSLProtocols                      Directive     = "ssl_protocols"
	DirectiveSSLECDHCurve                      Directive     = "ssl_ecdh_curve"
	DirectiveSSLConfCommand                    Directive     = "ssl_conf_command"
	DirectiveSSLCertificate                    Directive     = "ssl_certificate"
	DirectiveSSLDHParam                        Directive     = "ssl_dhparam"
	DirectiveSSLEngine                         Directive     = "SSLEngine"
	DirectiveECDHParameters                    Directive     = "ECDHParameters"
	DirectiveSSLProtocol                       Directive     = "SSLProtocol"
	DirectiveSSLOpenSSLConfCmd                 Directive     = "SSLOpenSSLConfCmd"
	DirectiveSSLCertificateFile                Directive     = "SSLCertificateFile"
	DirectiveBindCurves                        Directive     = "curves"
	DirectiveHAProxyBindCurves                 Directive     = "ssl-default-bind-curves"
	DirectiveHAProxyBindOptions                Directive     = "ssl-default-bind-options"
	DirectiveHAProxyCiphersuites               Directive     = "ssl-default-bind-ciphersuites"
	DirectiveHAProxyBind                       Directive     = "bind"
	DirectiveSSLMinVer                         Directive     = "ssl-min-ver"
	DirectiveGroups                            Directive     = "Groups"
	DirectiveMinProtocol                       Directive     = "MinProtocol"
	DirectiveProtocol                          Directive     = "Protocol"
	DirectiveDHParameters                      Directive     = "DHParameters"
	DirectiveOpenSSLConf                       Directive     = "openssl_conf"
	DirectiveSSLConf                           Directive     = "ssl_conf"
	DirectiveSystemDefault                     Directive     = "system_default"
	DirectiveCipherString                      Directive     = "CipherString"
	DirectiveCiphersuites                      Directive     = "Ciphersuites"
	DirectiveCurves                            Directive     = "Curves"
	DirectiveMaxProtocol                       Directive     = "MaxProtocol"
	DirectiveServerRoot                        Directive     = "ServerRoot"
	DirectiveCRTBase                           Directive     = "crt-base"
	DirectiveCABase                            Directive     = "ca-base"
	DirectiveCAFile                            Directive     = "ca-file"
	DirectiveSSLDHParamFile                    Directive     = "ssl-dh-param-file"
	DirectivePostfixSMTPDTLSProtocols          Directive     = "smtpd_tls_protocols"
	DirectivePostfixSMTPDMandatoryTLSProtocols Directive     = "smtpd_tls_mandatory_protocols"
	DirectivePostfixSMTPDTLSEECDHGrade         Directive     = "smtpd_tls_eecdh_grade"
	DirectivePostfixTLSEECDHAutoCurves         Directive     = "tls_eecdh_auto_curves"
	DirectivePostfixSMTPDTLSCertFile           Directive     = "smtpd_tls_cert_file"
	DirectivePostfixSMTPDTLSDH1024ParamFile    Directive     = "smtpd_tls_dh1024_param_file"
	DirectivePostfixSMTPClientTLSProtocols     Directive     = "smtp_tls_protocols"
	DirectivePostfixSMTPClientMandatoryTLS     Directive     = "smtp_tls_mandatory_protocols"
	DirectivePostfixSMTPClientCertFile         Directive     = "smtp_tls_cert_file"
	DirectivePostfixSMTPDSecurityLevel         Directive     = "smtpd_tls_security_level"
	DirectivePostfixSMTPClientSecurityLevel    Directive     = "smtp_tls_security_level"
	DirectivePostfixSMTPDWrapperMode           Directive     = "smtpd_tls_wrappermode"
	DirectivePostfixSMTPDUseTLS                Directive     = "smtpd_use_tls"
	DirectivePostfixSMTPDEnforceTLS            Directive     = "smtpd_enforce_tls"
	DirectivePostfixSMTPUseTLS                 Directive     = "smtp_use_tls"
	DirectivePostfixSMTPEnforceTLS             Directive     = "smtp_enforce_tls"
	DirectivePostfixTLSFFDHEAutoGroups         Directive     = "tls_ffdhe_auto_groups"
	DirectiveDovecotInclude                    Directive     = "!include"
	DirectiveDovecotIncludeTry                 Directive     = "!include_try"
	DirectiveDovecotSSL                        Directive     = "ssl"
	DirectiveDovecotSSLMinProtocol             Directive     = "ssl_min_protocol"
	DirectiveDovecotSSLCurveList               Directive     = "ssl_curve_list"
	DirectiveDovecotSSLCert                    Directive     = "ssl_cert"
	DirectiveDovecotSSLServerCertFile          Directive     = "ssl_server_cert_file"
	DirectiveDovecotSSLDH                      Directive     = "ssl_dh"
	DirectiveDovecotSSLServerDHFile            Directive     = "ssl_server_dh_file"
	DirectiveUnknown                           Directive     = "unknown"
	OpenSSLStandaloneSystemDefault                           = "__system_default__"
	DefaultNginxOldestSupported                DefaultBasis  = "nginx_1_23_4_oldest_supported"
	DefaultApacheBuildDependent                DefaultBasis  = "apache_build_dependent"
	DefaultHAProxy32MinTLS12                   DefaultBasis  = "haproxy_3_2_min_tls12"
	DefaultOpenSSLNoSystemDefault              DefaultBasis  = "openssl_no_system_default"
	DefaultPostfix3xTLS10                      DefaultBasis  = "postfix_3x_effective_tls1_minimum"
	DefaultDovecot23TLS12                      DefaultBasis  = "dovecot_2_3_15_and_2_4_tls12"
	DefaultDovecotPre2315TLS1                  DefaultBasis  = "dovecot_pre_2_3_15_tls1"
	DefaultDovecotUnknownTLS1                  DefaultBasis  = "dovecot_unknown_version_tls1"
	DimensionGroups                            Dimension     = "groups"
	DimensionProtocols                         Dimension     = "protocols"
	DimensionDHParam                           Dimension     = "dhparam"
	HAProxyNoSSLv3                             HAProxyOption = "no-sslv3"
	HAProxyNoTLSv10                            HAProxyOption = "no-tlsv10"
	HAProxyNoTLSv11                            HAProxyOption = "no-tlsv11"
	HAProxyNoTLSv12                            HAProxyOption = "no-tlsv12"
	HAProxyNoTLSv13                            HAProxyOption = "no-tlsv13"
	HAProxyForceSSLv3                          HAProxyOption = "force-sslv3"
	HAProxyForceTLSv10                         HAProxyOption = "force-tlsv10"
	HAProxyForceTLSv11                         HAProxyOption = "force-tlsv11"
	HAProxyForceTLSv12                         HAProxyOption = "force-tlsv12"
	HAProxyForceTLSv13                         HAProxyOption = "force-tlsv13"
	HAProxySSLMinVersion                       HAProxyOption = "ssl-min-ver"
	HAProxySSLMaxVersion                       HAProxyOption = "ssl-max-ver"
)

var knownDirectives = []Directive{DirectiveInclude, DirectiveIncludeOptional, DirectiveSSLProtocols, DirectiveSSLECDHCurve, DirectiveSSLConfCommand, DirectiveSSLCertificate, DirectiveSSLDHParam, DirectiveSSLEngine, DirectiveECDHParameters, DirectiveSSLProtocol, DirectiveSSLOpenSSLConfCmd, DirectiveSSLCertificateFile, DirectiveBindCurves, DirectiveHAProxyBind, DirectiveHAProxyBindCurves, DirectiveHAProxyBindOptions, DirectiveHAProxyCiphersuites, DirectiveSSLMinVer, DirectiveGroups, DirectiveMinProtocol, DirectiveProtocol, DirectiveMaxProtocol, DirectiveDHParameters, DirectiveOpenSSLConf, DirectiveSSLConf, DirectiveSystemDefault, DirectiveCipherString, DirectiveCiphersuites, DirectiveCurves, DirectiveServerRoot, DirectiveCRTBase, DirectiveCABase, DirectiveCAFile, DirectiveSSLDHParamFile, DirectivePostfixSMTPDTLSProtocols, DirectivePostfixSMTPDMandatoryTLSProtocols, DirectivePostfixSMTPDTLSEECDHGrade, DirectivePostfixTLSEECDHAutoCurves, DirectivePostfixSMTPDTLSCertFile, DirectivePostfixSMTPDTLSDH1024ParamFile, DirectivePostfixSMTPClientTLSProtocols, DirectivePostfixSMTPClientMandatoryTLS, DirectivePostfixSMTPClientCertFile, DirectivePostfixSMTPDSecurityLevel, DirectivePostfixSMTPClientSecurityLevel, DirectivePostfixSMTPDWrapperMode, DirectivePostfixSMTPDUseTLS, DirectivePostfixSMTPDEnforceTLS, DirectivePostfixSMTPUseTLS, DirectivePostfixSMTPEnforceTLS, DirectivePostfixTLSFFDHEAutoGroups, DirectiveOpenVPNTLSVersionMin, DirectiveOpenVPNTLSGroups, DirectiveOpenVPNECDHCurve, DirectiveOpenVPNTLSCrypt, DirectiveOpenVPNCert, DirectiveOpenVPNDH, DirectiveOpenVPNConfig, DirectiveOpenVPNTLSServer, DirectiveOpenVPNTLSClient, DirectiveOpenVPNServer, DirectiveOpenVPNClient, DirectiveDovecotInclude, DirectiveDovecotIncludeTry, DirectiveDovecotSSL, DirectiveDovecotSSLMinProtocol, DirectiveDovecotSSLCurveList, DirectiveDovecotSSLCert, DirectiveDovecotSSLServerCertFile, DirectiveDovecotSSLDH, DirectiveDovecotSSLServerDHFile}

var errUnknownDirective = errors.New("unknown TLS configuration directive")
var errUnbalancedNginxContext = errors.New("unbalanced nginx serving context")
var errNestedApacheVirtualHost = errors.New("nested Apache VirtualHost")
var errUnclosedApacheVirtualHost = errors.New("unclosed Apache VirtualHost")

var ErrConfigLineLimit = errors.New("configuration line limit exceeded")
var ErrConfigStatementLimit = errors.New("configuration statement limit exceeded")
var ErrDirectiveLimit = errors.New("directive limit exceeded")
var ErrPostfixServiceLimit = errors.New("Postfix service limit exceeded")
var ErrConfigBlockDepth = errors.New("configuration block depth exceeded")
var ErrRepeatedOpenSSLStructure = errors.New("repeated OpenSSL section or activation-chain key")
var ErrConfigInput = errors.New("invalid or oversized configuration input")
var ErrUnsupportedConfigStructure = errors.New("unsupported configuration structure")

func ParseDirective(raw string) (Directive, bool) {
	for _, directive := range knownDirectives {
		if strings.EqualFold(raw, string(directive)) {
			return directive, true
		}
	}
	return "", false
}
func (value *Directive) UnmarshalText(data []byte) error {
	parsed, ok := ParseDirective(string(data))
	if ok {
		*value = parsed
		return nil
	}
	return errUnknownDirective
}

type Observation struct {
	Software     Software
	Scope        Scope
	Groups       []catalog.Group
	GroupsScope  Scope
	GroupsSource ValueSource
	MinVersion   catalog.TLSVersion
	VersionScope Scope
	VersionSrc   ValueSource
	CertPaths    []string
	CAPaths      []string
	DHParamPaths []string
	DHParamBits  int
	DHParamScope Scope
	Unresolved   []Directive
	// UnresolvedNonGrading names directives whose value could not be read but
	// that no grade depends on (a certificate path); they are reported without
	// withholding any grade.
	UnresolvedNonGrading []Directive
	// HybridBasis names the missing release evidence when Postfix hybrid
	// groups were withheld.
	HybridBasis              []PostfixHybridBasis
	Unparsed                 []Directive
	UnknownGroups            bool
	Complete                 bool
	DirectiveCount           int
	LineCount                int
	ServerContexts           int
	ServerGroupsSet          bool
	ServerGroupDirective     Directive
	ServerVersionsSet        bool
	ServerVersionDirective   Directive
	OpenSSLSystemDefaultRef  string
	OpenSSLSystemDefaultSeen bool
	CertificatesOutsideRoots int
	TLSContext               bool
	TLSConfigured            bool
	TLSListenerEnabled       bool
	TLSStatusUnresolved      bool
	ApacheProtocolRelative   bool
	ContextsSkippedNonTLS    int
	NoTLSContexts            bool
	ContextFamily            NginxKeyword
	ServerRoot               string
	CRTBase                  string
	CABase                   string
	ConfCommands             []ConfCommand
	ConfCommandsSet          bool
	DefaultBasis             DefaultBasis
	Contexts                 []Observation
	Profile                  catalog.Profile
	TLSCrypt                 TLSCryptMode
	CDSeen                   bool
}

type Include struct {
	Path     string
	Optional bool
	Scope    Scope
	Context  int
	Section  string
	Family   NginxKeyword
}

type ConfCommand struct {
	Command Directive
	Values  []string
	Scope   Scope
}

// ParseConfig parses the bounded directive subset shared by host TLS config
// formats. Includes are returned as names for the caller to resolve safely.
func ParseConfig(data []byte, software Software) (Observation, []Include, error) {
	return ParseConfigWithSystemDefault(data, software, "")
}

func SourceStatements(data []byte, software Software) ([]string, error) {
	if software == SoftwareOpenVPN {
		return openVPNStatements(data)
	}
	if strings.Count(string(data), "\n")+1 > 10000 {
		return nil, ErrConfigLineLimit
	}
	switch software {
	case SoftwareNginx:
		return nginxStatements(data)
	case SoftwareHAProxy:
		return haproxyStatements(data)
	case SoftwareApache, SoftwareOpenSSL:
		return continuedConfigStatements(data, software)
	default:
		return strings.Split(string(data), "\n"), nil
	}
}

func continuedConfigStatements(data []byte, software Software) ([]string, error) {
	physical := strings.Split(string(data), "\n")
	statements := make([]string, 0, len(physical))
	var current strings.Builder
	continued := false
	appendStatement := func(value string) {
		if continued {
			value = markContinuedStatement(value, software)
		}
		statements = append(statements, value)
		current.Reset()
		continued = false
	}
	for _, line := range physical {
		line = strings.TrimSuffix(line, "\r")
		if continued {
			line = strings.TrimLeft(line, " \t")
		}
		trimmed := strings.TrimRight(line, " \t")
		if strings.HasSuffix(trimmed, "\\") {
			current.WriteString(strings.TrimSuffix(trimmed, "\\"))
			continued = true
			continue
		}
		if continued {
			current.WriteString(line)
			appendStatement(current.String())
		} else {
			statements = append(statements, line)
		}
		if len(statements) > maxConfigStatements {
			return nil, ErrConfigStatementLimit
		}
	}
	if continued {
		appendStatement(current.String())
	}
	if len(statements) > maxConfigStatements {
		return nil, ErrConfigStatementLimit
	}
	return statements, nil
}

func markContinuedStatement(statement string, software Software) string {
	start := 0
	for start < len(statement) && (statement[start] == ' ' || statement[start] == '\t') {
		start++
	}
	end := start
	for end < len(statement) && statement[end] != ' ' && statement[end] != '\t' {
		end++
	}
	if start == end {
		return statement + ` ""`
	}
	if software == SoftwareOpenSSL && statement[start] == '[' && strings.HasSuffix(statement, "]") {
		closing := len(statement) - 1
		return statement[:closing] + `""` + statement[closing:]
	}
	return statement[:end] + `""` + statement[end:]
}

func ParseConfigForSplicing(data []byte, software Software, inheritedSystemDefault, initialSection string) (Observation, []Include, []string, error) {
	statements, err := SourceStatements(data, software)
	if err != nil {
		return Observation{Software: software, Complete: false}, nil, nil, err
	}
	observation, includes, err := ParseConfigStatementsForSplicing(data, software, inheritedSystemDefault, initialSection, statements)
	return observation, includes, statements, err
}

func ParseConfigStatementsForSplicing(data []byte, software Software, inheritedSystemDefault, initialSection string, statements []string) (Observation, []Include, error) {
	return parseConfigFlatStatements(data, software, inheritedSystemDefault, initialSection, statements)
}

func ParseConfigWithSystemDefault(data []byte, software Software, inheritedSystemDefault string) (Observation, []Include, error) {
	return ParseConfigWithState(data, software, inheritedSystemDefault, "")
}

func ParseConfigWithState(data []byte, software Software, inheritedSystemDefault, initialSection string) (Observation, []Include, error) {
	statements, err := SourceStatements(data, software)
	if err != nil {
		return Observation{Software: software, Complete: false}, nil, err
	}
	base, includes, err := parseConfigFlatStatements(data, software, inheritedSystemDefault, initialSection, statements)
	if err != nil || software == SoftwareOpenSSL || software == SoftwarePostfix || software == SoftwareDovecot || software == SoftwareOpenVPN || software == SoftwareSSHClient {
		return base, includes, err
	}
	if software == SoftwareNginx || software == SoftwareApache {
		base.Contexts, err = treeContextsFromStatements(statements, software, inheritedSystemDefault, initialSection)
		if err != nil {
			base.Complete = false
			return base, includes, err
		}
		base.ServerContexts = len(base.Contexts)
		return base, includes, nil
	}
	base.Contexts, err = haproxyContextObservations(statements, inheritedSystemDefault, initialSection)
	if err != nil {
		base.Complete = false
		return base, includes, err
	}
	base.ServerContexts = len(base.Contexts)
	unsupportedInclude := false
	for _, directive := range base.Unparsed {
		unsupportedInclude = unsupportedInclude || directive == DirectiveUnknown
	}
	sectionUnknown := nonPlainHAProxySection(statements)
	conditionalUnknown, conditionalActivation := haProxyConditionalHazard(statements)
	if unsupportedInclude || sectionUnknown || conditionalUnknown {
		for i := range base.Contexts {
			if base.Contexts[i].Scope != ScopeBind {
				continue
			}
			if unsupportedInclude {
				base.Contexts[i].Unparsed = appendUnique(base.Contexts[i].Unparsed, DirectiveUnknown)
			}
			if sectionUnknown || conditionalUnknown {
				base.Contexts[i].Unresolved = appendUnique(base.Contexts[i].Unresolved, DirectiveUnknown)
			}
			base.Contexts[i].GroupsSource = ValueExplicit
			base.Contexts[i].VersionSrc = ValueExplicit
			if sectionUnknown || conditionalActivation {
				base.Contexts[i].TLSContext = true
				base.Contexts[i].TLSStatusUnresolved = true
			}
		}
	}
	return base, includes, nil
}

func nonPlainHAProxySection(statements []string) bool {
	for _, statement := range statements {
		fields, err := haproxyTokens(statement)
		if err != nil || len(fields) == 0 || PlainStatement(statement, SoftwareHAProxy) {
			continue
		}
		keyword, _ := ParseHAProxyKeyword(CanonicalKeyword(fields[0], SoftwareHAProxy))
		switch keyword {
		case HAProxySectionGlobal, HAProxySectionDefaults, HAProxySectionFrontend, HAProxySectionListen, HAProxySectionBackend:
			return true
		}
	}
	return false
}

func haProxyConditionalHazard(statements []string) (bool, bool) {
	depth := 0
	hazard, activation := false, false
	for _, statement := range statements {
		fields, err := haproxyTokens(statement)
		if err != nil || len(fields) == 0 {
			continue
		}
		keyword, _ := ParseHAProxyKeyword(CanonicalKeyword(fields[0], SoftwareHAProxy))
		switch keyword {
		case HAProxyConditionalIf:
			depth++
			continue
		case HAProxyConditionalEndIf:
			if depth > 0 {
				depth--
			}
			continue
		case HAProxyConditionalElseIf, HAProxyConditionalElse:
			continue
		}
		if depth == 0 {
			continue
		}
		if keyword == HAProxyKeywordBind || keyword == HAProxySectionGlobal || keyword == HAProxySectionDefaults || keyword == HAProxySectionFrontend || keyword == HAProxySectionListen || keyword == HAProxySectionBackend {
			hazard, activation = true, true
			continue
		}
		directive, directiveErr := ParseHAProxyDirective(CanonicalKeyword(fields[0], SoftwareHAProxy))
		if directiveErr == nil {
			switch directive {
			case HAProxySSLDefaultBindCurves, HAProxySSLDefaultBindOptions, HAProxySSLMinVer, HAProxySSLMaxVer, HAProxyDHParamFile, HAProxyCRTBase, HAProxyCABase, HAProxyCAFile:
				hazard = true
			}
		}
	}
	return hazard, activation
}

func parseConfigFlat(data []byte, software Software, inheritedSystemDefault, initialSection string) (Observation, []Include, error) {
	statements, err := SourceStatements(data, software)
	if err != nil {
		return Observation{Software: software, Complete: false}, nil, err
	}
	return parseConfigFlatStatements(data, software, inheritedSystemDefault, initialSection, statements)
}

func parseConfigFlatStatements(data []byte, software Software, inheritedSystemDefault, initialSection string, lines []string) (Observation, []Include, error) {
	return parseConfigFlatStatementsMode(data, software, inheritedSystemDefault, initialSection, lines, true)
}

func parseConfigFlatStatementsMode(data []byte, software Software, inheritedSystemDefault, initialSection string, lines []string, applyCommands bool) (Observation, []Include, error) {
	if software == SoftwareOpenVPN {
		return parseOpenVPNConfig(data, lines)
	}
	if software == SoftwarePostfix {
		observation, err := parsePostfixConfig(data, lines)
		return observation, nil, err
	}
	if software == SoftwareDovecot {
		return parseDovecotConfig(data, lines)
	}
	obs := Observation{Software: software, Scope: ScopeGlobal, Complete: true}
	if len(data) > 1<<20 || !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		obs.Complete = false
		return obs, nil, errors.New("invalid or oversized configuration")
	}
	var includes []Include
	var blocks []string
	section := initialSection
	if section == "" && inheritedSystemDefault != OpenSSLStandaloneSystemDefault {
		section = inheritedSystemDefault
	}
	var opensslInitRef, sslConfRef, systemDefaultRef string
	currentScope := ScopeGlobal
	var haproxyOptions haproxyVersionOptions
	var deferredCommands []ConfCommand
	if software == SoftwareApache {
		obs.ServerContexts = 1
	}
	if inheritedSystemDefault == OpenSSLStandaloneSystemDefault || inheritedSystemDefault != "" && section == inheritedSystemDefault {
		currentScope = ScopeSystemDefault
		obs.OpenSSLSystemDefaultSeen = true
	}
	directives := 0
	if len(lines) > 10000 {
		obs.Complete = false
		return obs, nil, ErrConfigLineLimit
	}
	if software == SoftwareOpenSSL && repeatedOpenSSLStructure(lines) {
		obs.Complete = false
		withholdAll(&obs, DirectiveUnknown, ScopeSystemDefault, true)
		return obs, nil, ErrRepeatedOpenSSLStructure
	}
	obs.LineCount = len(lines)
	if software == SoftwareApache || software == SoftwareHAProxy || software == SoftwareOpenSSL {
		obs.LineCount = strings.Count(string(data), "\n") + 1
	}
	if software == SoftwareApache || software == SoftwareHAProxy || software == SoftwareOpenSSL {
		obs.LineCount = strings.Count(string(data), "\n") + 1
	}
	for _, raw := range lines {
		plain := PlainStatement(raw, software)
		if len(raw) > 64<<10 {
			obs.Complete = false
			return obs, nil, ErrConfigLineLimit
		}
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if software == SoftwareHAProxy {
			var lexErr error
			fields, lexErr = haproxyTokens(line)
			if lexErr != nil {
				obs.Complete = false
				return obs, includes, lexErr
			}
		}
		if software == SoftwareOpenSSL {
			sourceLine := line
			if comment := strings.IndexByte(sourceLine, '#'); comment >= 0 {
				sourceLine = strings.TrimSpace(sourceLine[:comment])
			}
			sourceFields := strings.Fields(sourceLine)
			if len(sourceFields) > 0 {
				first := sourceFields[0]
				compactPath := ""
				if equal := strings.IndexByte(first, '='); equal >= 0 {
					compactPath = first[equal+1:]
					first = first[:equal]
				}
				if CanonicalKeyword(first, software) != string(OpenSSLInclude) {
					first = ""
				}
				if first == string(OpenSSLInclude) {
					if !plain {
						withholdAll(&obs, DirectiveInclude, currentScope, true)
						continue
					}
					include := compactPath
					if include == "" {
						switch {
						case len(sourceFields) == 2 && strings.HasPrefix(sourceFields[1], "="):
							include = strings.TrimPrefix(sourceFields[1], "=")
						case len(sourceFields) == 2:
							include = sourceFields[1]
						case len(sourceFields) == 3 && sourceFields[1] == "=":
							include = sourceFields[2]
						}
					}
					if include == "" {
						unresolved(&obs, DirectiveInclude)
						continue
					}
					includes = append(includes, newInclude(strings.Trim(include, "\""), false, currentScope, -1, section, nginxContextFamily(blocks)))
					continue
				}
			}
		}
		if software == SoftwareOpenSSL && strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			if !plain {
				withholdAll(&obs, DirectiveUnknown, currentScope, true)
				continue
			}
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			currentScope = ScopeGlobal
			if inheritedSystemDefault == OpenSSLStandaloneSystemDefault && section == "" || inheritedSystemDefault != "" && inheritedSystemDefault != OpenSSLStandaloneSystemDefault && section == inheritedSystemDefault || systemDefaultRef != "" && section == systemDefaultRef {
				obs.OpenSSLSystemDefaultSeen = true
				currentScope = ScopeSystemDefault
			}
			continue
		}
		if software != SoftwareNginx && software != SoftwareHAProxy {
			comment := strings.IndexByte(line, '#')
			if comment >= 0 {
				line = strings.TrimSpace(line[:comment])
			}
		}
		if software == SoftwareOpenSSL {
			if comment := strings.IndexByte(line, ';'); comment >= 0 {
				line = strings.TrimSpace(line[:comment])
			}
		}
		if line == "" {
			continue
		}
		if software == SoftwareNginx {
			if strings.HasSuffix(line, "{") {
				block := strings.TrimSpace(strings.TrimSuffix(line, "{"))
				blockFields := strings.Fields(block)
				keyword := NginxKeyword("")
				if len(blockFields) > 0 {
					keyword, _ = ParseNginxKeyword(CanonicalKeyword(blockFields[0], software))
				}
				if !plain && keyword != "" {
					withholdAll(&obs, DirectiveUnknown, currentScope, true)
				}
				blocks = append(blocks, string(keyword))
				if keyword == NginxBlockHTTP {
					currentScope = ScopeHTTP
					obs.ContextFamily = NginxBlockHTTP
				} else if keyword == NginxBlockStream {
					currentScope = ScopeStream
					obs.ContextFamily = NginxBlockStream
				} else if keyword == NginxBlockMail {
					currentScope = ScopeMail
					obs.ContextFamily = NginxBlockMail
				} else if keyword == NginxBlockServer {
					currentScope = ScopeServer
					obs.ServerContexts++
					obs.ContextFamily = nginxContextFamily(blocks)
				}
				continue
			}
			if line == "}" {
				if len(blocks) > 0 {
					blocks = blocks[:len(blocks)-1]
				}
				currentScope = ScopeGlobal
				for _, block := range blocks {
					keyword, _ := ParseNginxKeyword(CanonicalKeyword(block, software))
					if keyword == NginxBlockServer {
						currentScope = ScopeServer
					} else if keyword == NginxBlockHTTP && currentScope != ScopeServer {
						currentScope = ScopeHTTP
					} else if keyword == NginxBlockStream && currentScope != ScopeServer {
						currentScope = ScopeStream
					} else if keyword == NginxBlockMail && currentScope != ScopeServer {
						currentScope = ScopeMail
					}
				}
				continue
			}
		}
		if software == SoftwareApache {
			keyword, opening := apacheTag(line)
			if !plain && (keyword == ApacheTagVirtualHost || isApacheConditional(keyword)) {
				withholdAll(&obs, DirectiveUnknown, currentScope, keyword == ApacheTagVirtualHost || isApacheConditional(keyword))
			}
			if opening && keyword == ApacheTagVirtualHost {
				currentScope = ScopeServer
				obs.ServerContexts++
				continue
			}
			if !opening && keyword == ApacheTagVirtualHost {
				currentScope = ScopeGlobal
				continue
			}
			if keyword == ApacheTagIfModule {
				continue
			}
		}
		if software == SoftwareHAProxy {
			var keyword HAProxyKeyword
			if len(fields) > 0 {
				keyword, _ = ParseHAProxyKeyword(CanonicalKeyword(fields[0], software))
			}
			if keyword == HAProxySectionGlobal || keyword == HAProxySectionDefaults {
				currentScope = ScopeGlobal
				continue
			}
			if keyword == HAProxySectionFrontend || keyword == HAProxySectionListen || keyword == HAProxySectionBackend {
				currentScope = ScopeServer
				continue
			}
			if keyword == HAProxyKeywordBind {
				currentScope = ScopeBind
				obs.ServerContexts++
			}
		}
		line = strings.TrimSuffix(line, ";")
		if software != SoftwareHAProxy {
			fields = strings.Fields(line)
		}
		if len(fields) == 0 {
			continue
		}
		directives++
		obs.DirectiveCount = directives
		if directives > 10000 {
			obs.Complete = false
			return obs, includes, ErrDirectiveLimit
		}
		key, values := fields[0], fields[1:]
		if software == SoftwareOpenSSL {
			if pair := strings.SplitN(line, "=", 2); len(pair) == 2 {
				key = strings.TrimSpace(pair[0])
				values = strings.Fields(strings.TrimSpace(pair[1]))
			}
		}
		key = CanonicalKeyword(key, software)
		if !plain && withholdNonPlain(&obs, key, values, software, currentScope) {
			continue
		}
		if software == SoftwareHAProxy && strings.EqualFold(key, string(HAProxyUnsupportedInclude)) {
			obs.Unparsed = appendUnique(obs.Unparsed, DirectiveUnknown)
			obs.GroupsSource, obs.VersionSrc = ValueExplicit, ValueExplicit
			obs.GroupsScope, obs.VersionScope = currentScope, currentScope
			continue
		}
		if software == SoftwareNginx {
			directive, _ := ParseNginxDirective(key)
			if directive == NginxListen && currentScope == ScopeServer {
				for _, value := range values {
					keyword, _ := ParseNginxKeyword(value)
					if keyword == NginxListenerTLS || keyword == NginxListenerQUIC {
						obs.TLSContext = true
						obs.TLSListenerEnabled = true
					}
				}
				if len(values) > 0 && hasPlaceholder(values[0]) {
					obs.TLSContext, obs.TLSListenerEnabled, obs.TLSStatusUnresolved = true, true, true
					unresolved(&obs, DirectiveUnknown)
				}
			}
			if directive == NginxLegacySSL && len(values) > 0 {
				keyword, _ := ParseNginxKeyword(values[0])
				if keyword == NginxValueOn || keyword == NginxValueOff {
					obs.TLSConfigured = true
					obs.TLSContext = keyword == NginxValueOn || obs.TLSListenerEnabled
				} else if hasPlaceholder(values[0]) {
					obs.TLSConfigured, obs.TLSContext, obs.TLSStatusUnresolved = true, true, true
					unresolved(&obs, DirectiveUnknown)
				}
			}
		}
		if software == SoftwareApache {
			directive, _ := ParseApacheDirective(key)
			if directive == ApacheSSLEngine && len(values) > 0 {
				keyword, _ := ParseApacheKeyword(values[0])
				if keyword == ApacheValueOn || keyword == ApacheValueOff {
					obs.TLSConfigured = true
					obs.TLSContext = keyword == ApacheValueOn
				} else if hasPlaceholder(strings.Join(values, " ")) {
					obs.TLSConfigured = true
					obs.TLSContext = true
					obs.TLSStatusUnresolved = true
					unresolved(&obs, DirectiveSSLEngine)
				}
			}
		}
		if isNonGradingDirective(software, key) {
			continue
		}
		if software == SoftwareOpenSSL {
			pair := strings.SplitN(line, "=", 2)
			if len(pair) != 2 {
				continue
			}
			key = CanonicalKeyword(strings.TrimSpace(pair[0]), software)
			values = strings.Fields(strings.TrimSpace(pair[1]))
			refValue := ""
			if len(values) > 0 {
				refValue = strings.ToLower(strings.Trim(values[0], "\""))
			}
			if !plain && (key == string(DirectiveOpenSSLConf) || key == string(DirectiveSSLConf) || key == string(DirectiveSystemDefault)) {
				withholdAll(&obs, Directive(key), currentScope, true)
				continue
			}
			activationKey := false
			switch {
			case section == "" && strings.EqualFold(key, string(DirectiveOpenSSLConf)):
				activationKey = true
				if refValue == "" || hasPlaceholder(refValue) {
					unresolved(&obs, DirectiveOpenSSLConf)
					obs.GroupsSource = ValueExplicit
					obs.VersionSrc = ValueExplicit
					continue
				}
				opensslInitRef = refValue
			case section == opensslInitRef && opensslInitRef != "" && strings.EqualFold(key, string(DirectiveSSLConf)):
				activationKey = true
				if refValue == "" || hasPlaceholder(refValue) {
					unresolved(&obs, DirectiveSSLConf)
					obs.GroupsSource = ValueExplicit
					obs.VersionSrc = ValueExplicit
					continue
				}
				sslConfRef = refValue
			case section == sslConfRef && sslConfRef != "" && strings.EqualFold(key, string(DirectiveSystemDefault)):
				activationKey = true
				if refValue == "" || hasPlaceholder(refValue) {
					unresolved(&obs, DirectiveSystemDefault)
					obs.GroupsSource = ValueExplicit
					obs.VersionSrc = ValueExplicit
					continue
				}
				systemDefaultRef = refValue
			}
			if activationKey {
				continue
			}
			activeDefault := inheritedSystemDefault == OpenSSLStandaloneSystemDefault && section == "" || inheritedSystemDefault != "" && inheritedSystemDefault != OpenSSLStandaloneSystemDefault && section == inheritedSystemDefault || systemDefaultRef != "" && section == systemDefaultRef
			if !activeDefault {
				continue
			}
			currentScope = ScopeSystemDefault
			tlsPrefix := string(OpenSSLSectionKeywordTLS)
			if len(key) >= len(tlsPrefix) {
				keyword, keywordErr := ParseOpenSSLKeyword(key[:len(tlsPrefix)])
				if keywordErr == nil && keyword == OpenSSLSectionKeywordTLS {
					key = key[len(tlsPrefix):]
				}
			}
			if strings.EqualFold(key, string(DirectiveMaxProtocol)) {
				continue
			}
			if isOpenSSLNonGradingKey(key) {
				continue
			}
			activeDirective, activeErr := parseSoftwareDirective(key, SoftwareOpenSSL)
			groupDirective, versionDirective := dimensionDirectives(activeDirective, values, SoftwareOpenSSL)
			dhDirective := activeDirective == DirectiveDHParameters
			if !groupDirective && !versionDirective && !dhDirective {
				if activeErr != nil {
					obs.Unparsed = appendUnique(obs.Unparsed, DirectiveUnknown)
				}
				continue
			}
			if !plain {
				withholdDimension(&obs, activeDirective, currentScope, groupDirective, versionDirective, dhDirective)
				continue
			}
			if hasPlaceholder(strings.Join(values, " ")) {
				if groupDirective {
					obs.GroupsSource, obs.GroupsScope = ValueExplicit, ScopeSystemDefault
					unresolved(&obs, activeDirective)
				} else if versionDirective {
					obs.VersionSrc, obs.VersionScope = ValueExplicit, ScopeSystemDefault
					unresolved(&obs, activeDirective)
				} else {
					obs.DHParamScope = ScopeSystemDefault
					unresolved(&obs, activeDirective)
				}
				continue
			}
		}
		apacheConfCommand := software == SoftwareApache && strings.EqualFold(key, string(DirectiveSSLOpenSSLConfCmd))
		var apacheCommand Directive
		if apacheConfCommand {
			obs.ConfCommandsSet = true
			if len(values) < 2 {
				unresolved(&obs, DirectiveSSLOpenSSLConfCmd)
				obs.GroupsSource = ValueExplicit
				obs.VersionSrc = ValueExplicit
				continue
			}
			command, _ := ParseApacheKeyword(CanonicalKeyword(values[0], SoftwareApache))
			switch command {
			case ApacheCommandGroups:
				apacheCommand = DirectiveGroups
			case ApacheCommandCurves:
				apacheCommand = DirectiveCurves
			case ApacheCommandMinProtocol:
				apacheCommand = DirectiveMinProtocol
			case ApacheCommandProtocol:
				apacheCommand = DirectiveProtocol
			case ApacheCommandDHParameters:
				apacheCommand = DirectiveDHParameters
			case ApacheCommandCiphersuites:
				continue
			case ApacheCommandECDHParameters:
				apacheCommand = DirectiveECDHParameters
			default:
				if command == ApacheCommandOptions {
					continue
				}
				obs.Unparsed = appendUnique(obs.Unparsed, DirectiveSSLOpenSSLConfCmd)
				obs.GroupsSource, obs.VersionSrc = ValueExplicit, ValueExplicit
				continue
			}
			key = string(apacheCommand)
			values = values[1:]
			deferredCommands = append(deferredCommands, ConfCommand{Command: apacheCommand, Values: append([]string(nil), values...), Scope: currentScope})
			continue
		}
		if software == SoftwareHAProxy && strings.EqualFold(key, string(DirectiveHAProxyBind)) {
			obs.Scope = ScopeBind
			var options []string
			for i := 0; i < len(values); i++ {
				keyword, _ := ParseHAProxyKeyword(values[i])
				option, _ := ParseHAProxyOption(values[i])
				directive, _ := ParseHAProxyDirective(values[i])
				switch {
				case keyword == HAProxyKeywordCurves:
					if i+1 < len(values) {
						obs.ServerGroupsSet = true
						obs.ServerGroupDirective = DirectiveBindCurves
						obs.Groups = nil
						obs.UnknownGroups = false
						parseGroups(&obs, values[i+1], ValueExplicit)
					}
				case option == HAProxySSLMinVersion:
					obs.ServerVersionsSet = true
					obs.ServerVersionDirective = DirectiveSSLMinVer
					options = append(options, values[i])
					if i+1 < len(values) {
						options = append(options, values[i+1])
						i++
					}
				case option == HAProxySSLMaxVersion:
					obs.ServerVersionsSet = true
					obs.ServerVersionDirective = DirectiveSSLMinVer
					options = append(options, values[i])
					if i+1 < len(values) {
						options = append(options, values[i+1])
						i++
					}
				case isHAProxyVersionToggle(option):
					obs.ServerVersionsSet = true
					obs.ServerVersionDirective = DirectiveSSLMinVer
					options = append(options, values[i])
				case keyword == HAProxyKeywordCRT:
					if i+1 < len(values) {
						obs.CertPaths = append(obs.CertPaths, values[i+1])
					}
				case keyword == HAProxyKeywordCRTList:
					unresolved(&obs, DirectiveHAProxyBind)
					obs.GroupsSource, obs.VersionSrc = ValueExplicit, ValueExplicit
					obs.GroupsScope, obs.VersionScope = ScopeBind, ScopeBind
				case directive == HAProxyCAFile:
					if i+1 < len(values) {
						obs.CAPaths = append(obs.CAPaths, values[i+1])
					}
				}
			}
			if len(values) > 0 && hasPlaceholder(values[0]) && containsString(values, string(HAProxyKeywordSSL)) {
				obs.TLSStatusUnresolved = true
				unresolved(&obs, DirectiveUnknown)
				obs.GroupsSource, obs.VersionSrc = ValueExplicit, ValueExplicit
			}
			if containsString(values, string(HAProxyKeywordSSL)) {
				obs.TLSContext = true
			}
			bindOptions := haproxyOptions
			bindOptions.apply(options, ScopeBind)
			if version, configured := bindOptions.minimumEnabled(); configured {
				if version == "" {
					unresolved(&obs, DirectiveSSLMinVer)
					obs.VersionSrc, obs.VersionScope = ValueExplicit, ScopeBind
				} else {
					obs.MinVersion, obs.VersionSrc, obs.VersionScope = version, ValueExplicit, bindOptions.scope
				}
			}
			continue
		}
		if len(values) == 0 {
			d, directiveErr := parseSoftwareDirective(key, software)
			switch d {
			case DirectiveSSLECDHCurve, DirectiveBindCurves, DirectiveHAProxyBindCurves, DirectiveGroups:
				obs.GroupsSource = ValueExplicit
				obs.GroupsScope = currentScope
			case DirectiveSSLProtocols, DirectiveSSLProtocol, DirectiveSSLMinVer, DirectiveMinProtocol:
				obs.VersionSrc = ValueExplicit
				obs.VersionScope = currentScope
			case DirectiveSSLConfCommand:
				obs.ConfCommandsSet = true
				obs.GroupsSource = ValueExplicit
				obs.VersionSrc = ValueExplicit
				obs.GroupsScope = currentScope
				obs.VersionScope = currentScope
			case DirectiveOpenSSLConf, DirectiveSSLConf, DirectiveSystemDefault:
				obs.GroupsSource = ValueExplicit
				obs.VersionSrc = ValueExplicit
				obs.GroupsScope = currentScope
				obs.VersionScope = currentScope
			}
			if d == DirectiveInclude || d == DirectiveIncludeOptional {
				obs.Complete = false
			}
			if d != "" && !isNonGradingDirective(software, key) && (software != SoftwareOpenSSL || d == DirectiveOpenSSLConf || d == DirectiveSSLConf || d == DirectiveSystemDefault || currentScope == ScopeSystemDefault) {
				unresolved(&obs, d)
			}
			if software == SoftwareOpenSSL && currentScope == ScopeSystemDefault && directiveErr != nil && !isOpenSSLNonGradingKey(key) {
				obs.Unparsed = appendUnique(obs.Unparsed, DirectiveUnknown)
			}
			continue
		}
		directive, directiveErr := parseSoftwareDirective(key, software)
		if apacheConfCommand {
			directive, directiveErr = apacheCommand, nil
		}
		if directiveErr != nil {
			if software == SoftwareOpenSSL && currentScope == ScopeSystemDefault && isOpenSSLNonGradingKey(key) {
				continue
			}
			if isNonGradingDirective(software, key) {
				continue
			}
			if software == SoftwareOpenSSL && currentScope == ScopeSystemDefault {
				obs.Unparsed = appendUnique(obs.Unparsed, DirectiveUnknown)
				continue
			}
			if software == SoftwareNginx && (currentScope == ScopeServer || containsString(blocks, string(NginxBlockHTTP))) && strings.HasPrefix(strings.ToLower(key), string(NginxSSLDirectivePrefix)) {
				obs.Unparsed = appendUnique(obs.Unparsed, DirectiveUnknown)
				obs.GroupsSource, obs.VersionSrc = ValueExplicit, ValueExplicit
				obs.GroupsScope, obs.VersionScope = currentScope, currentScope
			}
			if apacheConfCommand {
				continue
			}
			continue
		}
		groupDirective, versionDirective := dimensionDirectives(directive, values, software)
		if (software == SoftwareNginx || software == SoftwareApache || software == SoftwareHAProxy) && (currentScope == ScopeServer || currentScope == ScopeBind) {
			if groupDirective {
				obs.ServerGroupsSet = true
				obs.ServerGroupDirective = directive
			}
			if versionDirective {
				obs.ServerVersionsSet = true
				obs.ServerVersionDirective = directive
			}
		}
		if groupDirective && obs.GroupsSource != "" && !ScopeCanOverride(obs.GroupsScope, currentScope) {
			continue
		}
		if versionDirective && obs.VersionSrc != "" && !ScopeCanOverride(obs.VersionScope, currentScope) {
			continue
		}
		if groupDirective && obs.GroupsSource != "" {
			obs.Groups = nil
			obs.UnknownGroups = false
		}
		if versionDirective && obs.VersionSrc != "" {
			obs.MinVersion = ""
		}
		obs.Scope = currentScope
		value := strings.Join(values, " ")
		if hasPlaceholder(value) && software != SoftwareOpenSSL {
			dhDirective := directive == DirectiveSSLDHParam || directive == DirectiveDHParameters || directive == DirectiveSSLDHParamFile
			if !groupDirective && !versionDirective && !dhDirective && directive != DirectiveInclude && directive != DirectiveIncludeOptional {
				continue
			}
			if groupDirective {
				obs.GroupsScope = currentScope
			}
			if versionDirective {
				obs.VersionScope = currentScope
			}
			switch directive {
			case DirectiveInclude, DirectiveIncludeOptional:
				obs.Complete = false
			case DirectiveSSLECDHCurve, DirectiveHAProxyBindCurves, DirectiveBindCurves, DirectiveGroups, DirectiveCurves:
				obs.GroupsSource = ValueExplicit
			case DirectiveSSLConfCommand:
				command, _ := ParseNginxKeyword(values[0])
				if command == NginxCommandMinProtocol || command == NginxCommandProtocol {
					obs.VersionSrc = ValueExplicit
				} else {
					obs.GroupsSource = ValueExplicit
				}
			case DirectiveSSLProtocol, DirectiveSSLProtocols, DirectiveMinProtocol, DirectiveProtocol, DirectiveSSLMinVer, DirectiveHAProxyBindOptions:
				obs.VersionSrc = ValueExplicit
			case DirectiveSSLDHParam, DirectiveDHParameters, DirectiveSSLDHParamFile:
				obs.DHParamScope = currentScope
			}
			unresolved(&obs, directive)
			continue
		}
		switch directive {
		case DirectiveHAProxyBindOptions:
			if software == SoftwareHAProxy {
				haproxyOptions.apply(values, currentScope)
				if version, configured := haproxyOptions.minimumEnabled(); configured {
					if version == "" {
						unresolved(&obs, DirectiveSSLMinVer)
						obs.VersionSrc, obs.VersionScope = ValueExplicit, haproxyOptions.scope
					} else {
						obs.MinVersion, obs.VersionSrc, obs.VersionScope = version, ValueExplicit, haproxyOptions.scope
					}
				}
			}
		case DirectiveServerRoot:
			if software == SoftwareApache {
				obs.ServerRoot = strings.Trim(values[0], "\"'")
			}
		case DirectiveCRTBase:
			if software == SoftwareHAProxy {
				obs.CRTBase = values[0]
			}
		case DirectiveCABase:
			if software == SoftwareHAProxy {
				obs.CABase = values[0]
			}
		case DirectiveCAFile:
			if software == SoftwareHAProxy {
				obs.CAPaths = append(obs.CAPaths, values[0])
			}
		case DirectiveSSLDHParamFile:
			if software == SoftwareHAProxy {
				obs.DHParamPaths = append(obs.DHParamPaths, values[0])
				obs.DHParamScope = currentScope
			}
		case DirectiveInclude:
			includes = append(includes, newInclude(values[0], false, currentScope, -1, section, nginxContextFamily(blocks)))
		case DirectiveIncludeOptional:
			includes = append(includes, newInclude(values[0], true, currentScope, -1, section, nginxContextFamily(blocks)))
		case DirectiveSSLECDHCurve, DirectiveHAProxyBindCurves, DirectiveBindCurves, DirectiveGroups, DirectiveCurves:
			if strings.EqualFold(value, string(NginxValueAuto)) || strings.EqualFold(value, string(DirectiveSystemDefault)) {
				obs.GroupsSource = ValueSystemDefault
				obs.GroupsScope = currentScope
				continue
			}
			parseGroups(&obs, value, ValueExplicit)
		case DirectiveSSLConfCommand:
			obs.ConfCommandsSet = true
			if len(values) > 0 {
				command, _ := ParseNginxKeyword(values[0])
				if command == NginxCommandCiphersuites {
					continue
				}
				var translated Directive
				switch command {
				case NginxCommandGroups:
					translated = DirectiveGroups
				case NginxCommandCurves:
					translated = DirectiveCurves
				case NginxCommandMinProtocol:
					translated = DirectiveMinProtocol
				case NginxCommandProtocol:
					translated = DirectiveProtocol
				case NginxCommandECDHParameters:
					translated = DirectiveECDHParameters
				}
				if translated != "" {
					deferredCommands = append(deferredCommands, ConfCommand{Command: translated, Values: append([]string(nil), values[1:]...), Scope: currentScope})
				} else {
					obs.Unparsed = appendUnique(obs.Unparsed, DirectiveSSLConfCommand)
					obs.GroupsSource, obs.VersionSrc = ValueExplicit, ValueExplicit
				}
			}
		case DirectiveSSLProtocol, DirectiveSSLProtocols:
			if software == SoftwareApache {
				parseApacheProtocolSet(&obs, values)
			} else {
				parseProtocolSet(&obs, values, ValueExplicit)
			}
		case DirectiveMinProtocol, DirectiveSSLMinVer:
			setMin(&obs, values[0], ValueExplicit)
		case DirectiveProtocol:
			parseProtocolCommand(&obs, values)
		case DirectiveSSLCertificate, DirectiveSSLCertificateFile:
			obs.CertPaths = append(obs.CertPaths, values[0])
		case DirectiveSSLDHParam, DirectiveDHParameters:
			obs.DHParamPaths = append(obs.DHParamPaths, values[0])
			obs.DHParamScope = currentScope
		case DirectiveOpenSSLConf:
			obs.Unparsed = appendUnique(obs.Unparsed, DirectiveOpenSSLConf)
		case DirectiveHAProxyCiphersuites, DirectiveCiphersuites, DirectiveCipherString:
			if software != SoftwareOpenSSL {
				obs.Unparsed = appendUnique(obs.Unparsed, directive)
			}
		}
	}
	obs.ConfCommands = append(obs.ConfCommands, deferredCommands...)
	if applyCommands {
		for _, command := range deferredCommands {
			groupCommand := command.Command == DirectiveGroups || command.Command == DirectiveCurves || command.Command == DirectiveECDHParameters
			currentScope := obs.VersionScope
			if groupCommand {
				currentScope = obs.GroupsScope
			}
			if currentScope != "" && !ScopeCanOverride(currentScope, command.Scope) {
				continue
			}
			if len(command.Values) == 0 || hasPlaceholder(strings.Join(command.Values, " ")) {
				unresolved(&obs, command.Command)
				if command.Command == DirectiveGroups || command.Command == DirectiveCurves || command.Command == DirectiveECDHParameters {
					obs.GroupsSource, obs.GroupsScope = ValueExplicit, command.Scope
				} else {
					obs.VersionSrc, obs.VersionScope = ValueExplicit, command.Scope
				}
				continue
			}
			obs.Scope = command.Scope
			switch command.Command {
			case DirectiveGroups, DirectiveCurves:
				obs.Groups, obs.UnknownGroups = nil, false
				obs.GroupsScope = command.Scope
				parseGroups(&obs, strings.Join(command.Values, " "), ValueExplicit)
			case DirectiveMinProtocol:
				setMin(&obs, command.Values[0], ValueExplicit)
			case DirectiveProtocol:
				parseProtocolCommand(&obs, command.Values)
			case DirectiveDHParameters:
				obs.DHParamPaths = append(obs.DHParamPaths, command.Values[0])
				obs.DHParamScope = command.Scope
			case DirectiveECDHParameters:
				unresolved(&obs, DirectiveECDHParameters)
				obs.GroupsSource, obs.GroupsScope = ValueExplicit, command.Scope
			}
		}
	}
	if systemDefaultRef != "" {
		obs.OpenSSLSystemDefaultRef = systemDefaultRef
	} else {
		obs.OpenSSLSystemDefaultRef = inheritedSystemDefault
	}
	return obs, includes, nil
}

func repeatedOpenSSLStructure(lines []string) bool {
	sections := make(map[string]struct{})
	activationKeys := make(map[string]struct{})
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		comment := strings.IndexAny(line, "#;")
		if comment >= 0 {
			line = strings.TrimSpace(line[:comment])
		}
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section := strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if _, found := sections[section]; found {
				return true
			}
			sections[section] = struct{}{}
			continue
		}
		pair := strings.SplitN(line, "=", 2)
		if len(pair) != 2 {
			continue
		}
		fields := strings.Fields(strings.TrimSpace(pair[0]))
		if len(fields) != 1 {
			continue
		}
		key := CanonicalKeyword(fields[0], SoftwareOpenSSL)
		switch key {
		case string(DirectiveOpenSSLConf), string(DirectiveSSLConf), string(DirectiveSystemDefault):
			if _, found := activationKeys[key]; found {
				return true
			}
			activationKeys[key] = struct{}{}
		}
	}
	return false
}

func nginxStatements(data []byte) ([]string, error) {
	var statements []string
	var current strings.Builder
	quote := byte(0)
	escaped, comment := false, false
	placeholder, lastDollar, tokenStart := false, false, true
	depth := 0
	flush := func(suffix string) {
		value := strings.TrimSpace(current.String())
		current.Reset()
		if value != "" {
			statements = append(statements, value+suffix)
		}
	}
	for _, c := range data {
		if comment {
			if c == '\n' {
				comment = false
				if current.Len() > 0 {
					current.WriteByte(' ')
				}
			}
			continue
		}
		if quote != 0 {
			current.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			if tokenStart {
				quote = c
			}
			current.WriteByte(c)
			lastDollar = false
			tokenStart = false
		case '#':
			if tokenStart {
				comment = true
				lastDollar = false
			} else {
				current.WriteByte(c)
			}
		case ';':
			flush(";")
			if len(statements) > maxConfigStatements {
				return nil, ErrConfigStatementLimit
			}
			placeholder, lastDollar, tokenStart = false, false, true
		case '{':
			if lastDollar {
				current.WriteByte(c)
				placeholder = true
				lastDollar = false
				continue
			}
			flush(" {")
			if len(statements) > maxConfigStatements {
				return nil, ErrConfigStatementLimit
			}
			depth++
			if depth > maxConfigBlockDepth {
				return nil, errConfigBlockDepth
			}
			placeholder, lastDollar, tokenStart = false, false, true
		case '}':
			if placeholder {
				current.WriteByte(c)
				placeholder = false
				lastDollar = false
				continue
			}
			if strings.TrimSpace(current.String()) != "" {
				return nil, errors.New("unterminated nginx statement")
			}
			depth--
			if depth < 0 {
				return nil, errors.New("unbalanced nginx brace")
			}
			statements = append(statements, "}")
			if len(statements) > maxConfigStatements {
				return nil, ErrConfigStatementLimit
			}
			placeholder, lastDollar, tokenStart = false, false, true
		case '\n', '\r', '\t', ' ':
			if current.Len() > 0 {
				current.WriteByte(' ')
			}
			lastDollar, tokenStart = false, true
		default:
			current.WriteByte(c)
			lastDollar = c == '$' || c == '%'
			tokenStart = false
		}
	}
	if quote != 0 || strings.TrimSpace(current.String()) != "" {
		return nil, errors.New("unterminated nginx statement")
	}
	if depth != 0 {
		return nil, errors.New("unbalanced nginx brace")
	}
	return statements, nil
}

func haproxyStatements(data []byte) ([]string, error) {
	physical, err := continuedConfigStatements(data, SoftwareHAProxy)
	if err != nil {
		return nil, err
	}
	logical := make([]string, 0, len(physical))
	for _, raw := range physical {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if _, err := haproxyTokens(line); err != nil {
			return nil, err
		}
		logical = append(logical, line)
	}
	return logical, nil
}

func haproxyTokens(line string) ([]string, error) {
	var tokens []string
	var token strings.Builder
	quote := byte(0)
	escaped := false
	started := false
	flush := func() {
		if started {
			tokens = append(tokens, token.String())
			token.Reset()
			started = false
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		if escaped {
			token.WriteByte(c)
			started = true
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			started = true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				token.WriteByte(c)
			}
			started = true
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			started = true
			continue
		}
		if c == '#' {
			break
		}
		if c == ' ' || c == '\t' {
			flush()
			continue
		}
		token.WriteByte(c)
		started = true
	}
	if quote != 0 || escaped {
		return nil, errors.New("malformed HAProxy quoting or escape")
	}
	flush()
	return tokens, nil
}

func hasPlaceholder(value string) bool {
	return strings.Contains(value, "${") || strings.Contains(value, "$") || strings.Contains(value, "%{")
}

func PlainStatement(statement string, software Software) bool {
	if software == SoftwareOpenVPN {
		return OpenVPNPlainStatement(statement)
	}
	if comment := strings.IndexByte(statement, '#'); comment >= 0 {
		if comment > 0 && statement[comment-1] != ' ' && statement[comment-1] != '\t' && statement[comment-1] != '\r' && statement[comment-1] != '\n' {
			return false
		}
		statement = statement[:comment]
	}
	if strings.ContainsAny(statement, "\\$") || strings.Contains(statement, "%{") {
		return false
	}
	if !strings.ContainsAny(statement, "\"'") {
		return true
	}
	if strings.Contains(statement, "'") {
		return false
	}
	return plainDoubleQuotedPathStatement(statement, software)
}

func plainDoubleQuotedPathStatement(statement string, software Software) bool {
	line := strings.TrimSpace(statement)
	if software == SoftwareNginx {
		line = strings.TrimSpace(strings.TrimSuffix(line, ";"))
	}
	if strings.Count(line, "\"") != 2 {
		return false
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return false
	}
	pathToken := ""
	if software == SoftwareOpenSSL {
		first := fields[0]
		if equal := strings.IndexByte(first, '='); equal >= 0 {
			if CanonicalKeyword(first[:equal], software) != string(OpenSSLInclude) || len(fields) != 1 {
				return false
			}
			pathToken = first[equal+1:]
		} else {
			if CanonicalKeyword(first, software) != string(OpenSSLInclude) {
				return false
			}
			switch {
			case len(fields) == 2 && strings.HasPrefix(fields[1], "="):
				pathToken = strings.TrimPrefix(fields[1], "=")
			case len(fields) == 2:
				pathToken = fields[1]
			case len(fields) == 3 && fields[1] == "=":
				pathToken = fields[2]
			default:
				return false
			}
		}
	} else {
		keyword := CanonicalKeyword(fields[0], software)
		switch software {
		case SoftwareNginx:
			directive, _ := ParseNginxDirective(keyword)
			if directive != NginxInclude && directive != NginxSSLCertificate && directive != NginxSSLDHParam || len(fields) != 2 {
				return false
			}
			pathToken = fields[1]
		case SoftwareApache:
			directive, _ := ParseApacheDirective(keyword)
			switch {
			case (directive == ApacheInclude || directive == ApacheIncludeOptional || directive == ApacheServerRoot || directive == ApacheSSLCertificateFile) && len(fields) == 2:
				pathToken = fields[1]
			case directive == ApacheSSLOpenSSLConfCmd && len(fields) == 3 && strings.EqualFold(CanonicalKeyword(fields[1], software), string(ApacheCommandDHParameters)):
				pathToken = fields[2]
			default:
				return false
			}
		case SoftwarePostfix:
			directive, _ := ParsePostfixDirective(keyword)
			if directive != PostfixSMTPDTLSCertFile && directive != PostfixSMTPClientCertFile &&
				directive != PostfixSMTPDTLSDH1024ParamFile {
				return false
			}
			_, pathToken, ok := strings.Cut(line, "=")
			if !ok {
				return false
			}
			pathToken = strings.TrimSpace(pathToken)
		case SoftwareDovecot:
			directive, _ := ParseDovecotDirective(keyword)
			switch directive {
			case DovecotInclude, DovecotIncludeTry:
				if len(fields) != 2 {
					return false
				}
				pathToken = fields[1]
			case DovecotSSLCert, DovecotSSLServerCertFile, DovecotSSLDH, DovecotSSLServerDHFile:
				_, value, ok := strings.Cut(line, "=")
				if !ok {
					return false
				}
				pathToken = strings.TrimSpace(value)
				if directive == DovecotSSLCert || directive == DovecotSSLDH {
					pathToken = strings.TrimPrefix(pathToken, "<")
					pathToken = strings.TrimSpace(pathToken)
				}
			default:
				return false
			}
		default:
			return false
		}
	}
	if len(pathToken) < 2 || pathToken[0] != '"' || pathToken[len(pathToken)-1] != '"' {
		return false
	}
	value := pathToken[1 : len(pathToken)-1]
	return value != "" && !strings.ContainsAny(value, "\"'\\$") && !strings.Contains(value, "%{")
}

func containsString(values []string, wanted string) bool {
	for _, value := range values {
		if strings.EqualFold(value, wanted) {
			return true
		}
	}
	return false
}

func apacheTag(line string) (ApacheKeyword, bool) {
	trimmed := strings.TrimSpace(line)
	if !strings.HasPrefix(trimmed, "<") {
		return "", true
	}
	opening := !strings.HasPrefix(trimmed, "</")
	name := strings.Trim(strings.TrimPrefix(trimmed, "<"), ">")
	name = strings.TrimPrefix(name, "/")
	fields := strings.Fields(name)
	if len(fields) == 0 {
		return "", opening
	}
	keyword, _ := ParseApacheKeyword(CanonicalKeyword(fields[0], SoftwareApache))
	return keyword, opening
}

func ParseHAProxyOption(raw string) (HAProxyOption, error) {
	for _, option := range []HAProxyOption{
		HAProxyNoSSLv3, HAProxyNoTLSv10, HAProxyNoTLSv11, HAProxyNoTLSv12, HAProxyNoTLSv13,
		HAProxyForceSSLv3, HAProxyForceTLSv10, HAProxyForceTLSv11, HAProxyForceTLSv12, HAProxyForceTLSv13,
		HAProxySSLMinVersion, HAProxySSLMaxVersion,
	} {
		if strings.EqualFold(raw, string(option)) {
			return option, nil
		}
	}
	return "", errors.New("unknown HAProxy TLS option")
}

func (value *HAProxyOption) UnmarshalText(data []byte) error {
	parsed, err := ParseHAProxyOption(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}
func unresolved(obs *Observation, directive Directive) {
	if directive == "" {
		directive = DirectiveUnknown
	}
	obs.Unresolved = appendUnique(obs.Unresolved, directive)
}

func withholdNonPlain(obs *Observation, rawKey string, values []string, software Software, scope Scope) bool {
	key := CanonicalKeyword(rawKey, software)
	directive, err := parseSoftwareDirective(key, software)
	if err != nil {
		return false
	}
	switch software {
	case SoftwareNginx:
		switch directive {
		case DirectiveInclude, DirectiveIncludeOptional:
			withholdAll(obs, directive, scope, true)
			return true
		case DirectiveSSLCertificate, DirectiveSSLCertificateFile:
			return true
		case DirectiveOpenSSLConf, DirectiveSSLConf:
			withholdAll(obs, directive, scope, false)
			return true
		case Directive(NginxListen), Directive(NginxLegacySSL):
			withholdAll(obs, DirectiveUnknown, scope, false)
			obs.TLSContext, obs.TLSConfigured, obs.TLSStatusUnresolved = true, true, true
			return true
		case DirectiveSSLConfCommand:
			if len(values) == 0 {
				withholdAll(obs, DirectiveUnknown, scope, false)
				return true
			}
			command, commandErr := ParseNginxKeyword(CanonicalKeyword(values[0], software))
			if commandErr != nil {
				withholdAll(obs, DirectiveUnknown, scope, false)
				return true
			}
			switch command {
			case NginxCommandGroups, NginxCommandCurves, NginxCommandECDHParameters:
				withholdDimension(obs, DirectiveGroups, scope, true, false, false)
			case NginxCommandMinProtocol, NginxCommandProtocol:
				withholdDimension(obs, DirectiveProtocol, scope, false, true, false)
			case NginxCommandCiphersuites:
				return true
			default:
				withholdAll(obs, DirectiveUnknown, scope, false)
			}
			return true
		}
	case SoftwareApache:
		switch directive {
		case DirectiveSSLEngine:
			withholdAll(obs, DirectiveSSLEngine, scope, true)
			return true
		case DirectiveSSLProtocol:
			withholdDimension(obs, directive, scope, false, true, false)
			return true
		case DirectiveSSLOpenSSLConfCmd:
			if len(values) > 0 {
				command, _ := ParseApacheKeyword(CanonicalKeyword(values[0], SoftwareApache))
				switch command {
				case ApacheCommandCiphersuites:
					return true
				case ApacheCommandGroups, ApacheCommandCurves, ApacheCommandECDHParameters:
					withholdDimension(obs, DirectiveGroups, scope, true, false, false)
				case ApacheCommandMinProtocol, ApacheCommandProtocol:
					withholdDimension(obs, DirectiveProtocol, scope, false, true, false)
				case ApacheCommandDHParameters:
					withholdDimension(obs, DirectiveDHParameters, scope, false, false, true)
				default:
					withholdAll(obs, directive, scope, false)
				}
			} else {
				withholdAll(obs, directive, scope, false)
			}
			return true
		case DirectiveInclude, DirectiveIncludeOptional, DirectiveServerRoot:
			withholdAll(obs, DirectiveUnknown, scope, true)
			return true
		case DirectiveSSLCertificateFile:
			return true
		}
	case SoftwareHAProxy:
		if isNonGradingDirective(software, key) {
			return true
		}
		if directive == DirectiveHAProxyBindOptions || directive == DirectiveHAProxyBindCurves {
			withholdAll(obs, DirectiveUnknown, scope, false)
			return true
		}
		switch directive {
		case DirectiveHAProxyBind:
			withholdAll(obs, DirectiveUnknown, scope, true)
			return true
		case DirectiveHAProxyBindOptions:
			withholdDimension(obs, DirectiveHAProxyBindOptions, scope, false, true, false)
			return true
		case DirectiveSSLMinVer:
			withholdDimension(obs, DirectiveSSLMinVer, scope, false, true, false)
			return true
		case DirectiveHAProxyBindCurves:
			withholdDimension(obs, DirectiveHAProxyBindCurves, scope, true, false, false)
			return true
		case DirectiveSSLDHParamFile, DirectiveCRTBase, DirectiveCABase, DirectiveCAFile:
			withholdAll(obs, DirectiveUnknown, scope, false)
			return true
		}
	case SoftwareOpenSSL:
		if directive == DirectiveInclude {
			withholdAll(obs, directive, scope, true)
			return true
		}
		if directive == DirectiveOpenSSLConf || directive == DirectiveSSLConf || directive == DirectiveSystemDefault {
			withholdAll(obs, directive, scope, true)
			return true
		}
	}
	group, protocol := dimensionDirectives(directive, values, software)
	dh := directive == DirectiveDHParameters || directive == DirectiveSSLDHParam || directive == DirectiveSSLDHParamFile
	if group || protocol || dh {
		withholdDimension(obs, directive, scope, group, protocol, dh)
		return true
	}
	return false
}

func withholdAll(obs *Observation, directive Directive, scope Scope, activation bool) {
	unresolved(obs, directive)
	obs.GroupsSource, obs.VersionSrc = ValueExplicit, ValueExplicit
	obs.GroupsScope, obs.VersionScope, obs.DHParamScope = scope, scope, scope
	if activation {
		obs.TLSContext = true
		obs.TLSConfigured = true
		obs.TLSStatusUnresolved = true
	}
}

func withholdDimension(obs *Observation, directive Directive, scope Scope, groups, protocols, dh bool) {
	unresolved(obs, directive)
	if groups {
		obs.GroupsSource, obs.GroupsScope = ValueExplicit, scope
	}
	if protocols {
		obs.VersionSrc, obs.VersionScope = ValueExplicit, scope
	}
	if dh {
		obs.DHParamScope = scope
	}
}

func appendUnique(dst []Directive, value Directive) []Directive {
	for _, old := range dst {
		if old == value {
			return dst
		}
	}
	return append(dst, value)
}

func newInclude(includePath string, optional bool, scope Scope, context int, section string, family NginxKeyword) Include {
	return Include{Path: includePath, Optional: optional, Scope: scope, Context: context, Section: section, Family: family}
}

func nginxContextFamily(blocks []string) NginxKeyword {
	var family NginxKeyword
	for _, block := range blocks {
		keyword, _ := ParseNginxKeyword(block)
		switch keyword {
		case NginxBlockHTTP, NginxBlockStream, NginxBlockMail:
			family = keyword
		}
	}
	return family
}
func appendUniqueGroup(dst []catalog.Group, value catalog.Group) []catalog.Group {
	for _, old := range dst {
		if old == value {
			return dst
		}
	}
	return append(dst, value)
}
func splitList(value string) []string {
	return strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == ',' || r == ' ' || r == '\t' || r == '/' })
}
func setMin(obs *Observation, value string, source ValueSource) {
	version, err := catalog.ParseTLSVersion(value)
	if err != nil {
		unresolved(obs, DirectiveMinProtocol)
		return
	}
	obs.MinVersion = version
	obs.VersionSrc = source
	obs.VersionScope = obs.Scope
}
func parseProtocolSet(obs *Observation, values []string, source ValueSource) {
	min := catalog.VersionTLS13
	any := false
	for _, value := range values {
		v, err := catalog.ParseTLSVersion(value)
		if err != nil {
			unresolved(obs, DirectiveSSLProtocols)
			return
		}
		any = true
		if v < min {
			min = v
		}
	}
	if any {
		obs.MinVersion = min
		obs.VersionSrc = source
		obs.VersionScope = obs.Scope
	}
}

func parseProtocolCommand(obs *Observation, values []string) {
	first := ""
	for _, raw := range values {
		for _, token := range strings.Split(raw, ",") {
			if strings.TrimSpace(token) != "" {
				first = strings.TrimSpace(token)
				break
			}
		}
		if first != "" {
			break
		}
	}
	if !strings.EqualFold(first, string(OpenSSLProtocolNone)) {
		unresolved(obs, DirectiveProtocol)
		obs.VersionSrc = ValueExplicit
		return
	}
	enabled := map[catalog.TLSVersion]bool{}
	versions := []catalog.TLSVersion{catalog.VersionTLS10, catalog.VersionTLS11, catalog.VersionTLS12, catalog.VersionTLS13}
	configured := false
	for _, raw := range values {
		for _, token := range strings.Split(raw, ",") {
			token = strings.TrimSpace(token)
			if token == "" {
				continue
			}
			remove := strings.HasPrefix(token, "-")
			if remove {
				token = strings.TrimPrefix(token, "-")
			}
			if strings.EqualFold(token, string(OpenSSLProtocolAll)) {
				for _, version := range versions {
					enabled[version] = !remove
				}
				configured = true
				continue
			}
			version, err := catalog.ParseTLSVersion(token)
			if err != nil {
				unresolved(obs, DirectiveProtocol)
				obs.VersionSrc = ValueExplicit
				return
			}
			enabled[version] = !remove
			configured = true
		}
	}
	for _, version := range versions {
		if enabled[version] {
			obs.MinVersion, obs.VersionSrc, obs.VersionScope = version, ValueExplicit, obs.Scope
			return
		}
	}
	if configured {
		unresolved(obs, DirectiveProtocol)
		obs.VersionSrc = ValueExplicit
	}
}

func parseGroups(obs *Observation, value string, source ValueSource) {
	obs.GroupsSource = source
	obs.GroupsScope = obs.Scope
	for _, token := range splitList(value) {
		token = strings.TrimLeft(token, "?*")
		if token == "" {
			continue
		}
		group, err := catalog.ParseGroup(token)
		if err != nil {
			obs.UnknownGroups = true
			continue
		}
		obs.Groups = appendUniqueGroup(obs.Groups, group)
	}
}

func parseApacheProtocolSet(obs *Observation, values []string) {
	active := map[catalog.TLSVersion]bool{}
	known := []catalog.TLSVersion{catalog.VersionTLS10, catalog.VersionTLS11, catalog.VersionTLS12, catalog.VersionTLS13}
	if len(values) > 0 && len(values[0]) > 0 && (values[0][0] == '+' || values[0][0] == '-') {
		obs.ApacheProtocolRelative = true
		for _, version := range known {
			active[version] = true
		}
	}
	ssl2Enabled, ssl3Enabled := false, false
	for _, raw := range values {
		operator := '+'
		value := raw
		if len(raw) > 0 && (raw[0] == '+' || raw[0] == '-' || raw[0] == '!') {
			operator = rune(raw[0])
			value = raw[1:]
		}
		keyword, _ := ParseApacheKeyword(value)
		if keyword == ApacheProtocolAll {
			for _, v := range known {
				active[v] = operator != '-' && operator != '!'
			}
			continue
		}
		if keyword == ApacheProtocolSSLv3 || keyword == ApacheProtocolSSLv2 {
			if keyword == ApacheProtocolSSLv3 {
				ssl3Enabled = operator != '-' && operator != '!'
			} else {
				ssl2Enabled = operator != '-' && operator != '!'
			}
			continue
		}
		version, err := catalog.ParseTLSVersion(value)
		if err != nil {
			unresolved(obs, DirectiveSSLProtocol)
			return
		}
		active[version] = operator != '-' && operator != '!'
	}
	var minimum catalog.TLSVersion
	for _, version := range known {
		if active[version] {
			minimum = version
			break
		}
	}
	if ssl2Enabled || ssl3Enabled {
		minimum = catalog.VersionTLS10
	}
	if minimum == "" {
		unresolved(obs, DirectiveSSLProtocol)
		return
	}
	obs.MinVersion = minimum
	obs.VersionSrc = ValueExplicit
	obs.VersionScope = obs.Scope
}

func dimensionDirectives(directive Directive, values []string, software Software) (bool, bool) {
	switch directive {
	case DirectiveSSLECDHCurve, DirectiveHAProxyBindCurves, DirectiveBindCurves, DirectiveGroups, DirectiveCurves:
		return true, false
	case DirectiveSSLProtocol, DirectiveSSLProtocols, DirectiveMinProtocol, DirectiveProtocol, DirectiveSSLMinVer, DirectiveHAProxyBindOptions:
		return false, true
	case DirectiveSSLConfCommand:
		if len(values) > 0 {
			if software != SoftwareNginx {
				return false, false
			}
			command, _ := ParseNginxKeyword(values[0])
			switch command {
			case NginxCommandGroups, NginxCommandCurves, NginxCommandECDHParameters:
				return true, false
			case NginxCommandMinProtocol, NginxCommandProtocol:
				return false, true
			default:
				return false, false
			}
		}
		return false, false
	}
	return false, false
}

// ScopeCanOverride reports whether candidate settings have equal or greater
// precedence than the existing scope.
func ScopeCanOverride(existing, candidate Scope) bool {
	if (existing == ScopeHTTP || existing == ScopeStream || existing == ScopeMail) &&
		(candidate == ScopeHTTP || candidate == ScopeStream || candidate == ScopeMail) && existing != candidate {
		return false
	}
	return scopeRank(candidate) >= scopeRank(existing)
}
func scopeRank(scope Scope) int {
	switch scope {
	case ScopeSystemDefault:
		return -1
	case ScopeGlobal, "":
		return 0
	case ScopeHTTP:
		return 1
	case ScopeStream, ScopeMail:
		return 1
	case ScopeServer, ScopeBind, ScopeClient:
		return 2
	case ScopeMandatory:
		return 2
	default:
		return 0
	}
}

func ParseSoftware(raw string) (Software, error) {
	switch Software(raw) {
	case SoftwareNginx, SoftwareApache, SoftwareHAProxy, SoftwareOpenSSL, SoftwarePostfix, SoftwareDovecot, SoftwareOpenVPN, SoftwareSSHClient:
		return Software(raw), nil
	}
	return "", errors.New("unknown TLS configuration software")
}
func (value *Software) UnmarshalText(data []byte) error {
	parsed, err := ParseSoftware(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

func ParseScope(raw string) (Scope, error) {
	switch Scope(raw) {
	case ScopeGlobal, ScopeServer, ScopeBind, ScopeMandatory, ScopeClient, ScopeSystemDefault, ScopeHTTP, ScopeStream, ScopeMail:
		return Scope(raw), nil
	}
	return "", errors.New("unknown TLS configuration scope")
}

func IsServingContext(observation Observation) bool {
	switch observation.Software {
	case SoftwareNginx:
		return observation.Scope == ScopeServer
	case SoftwareApache:
		return observation.Scope == ScopeGlobal || observation.Scope == ScopeServer
	case SoftwareHAProxy:
		return observation.Scope == ScopeBind
	default:
		return true
	}
}
func (value *Scope) UnmarshalText(data []byte) error {
	parsed, err := ParseScope(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

func ParseValueSource(raw string) (ValueSource, error) {
	switch ValueSource(raw) {
	case ValueExplicit, ValueDefault, ValueSystemDefault:
		return ValueSource(raw), nil
	}
	return "", errors.New("unknown TLS configuration value source")
}

func ParseDefaultBasis(raw string) (DefaultBasis, error) {
	value := DefaultBasis(raw)
	switch value {
	case DefaultNginxOldestSupported, DefaultApacheBuildDependent, DefaultHAProxy32MinTLS12, DefaultOpenSSLNoSystemDefault:
		return value, nil
	case DefaultPostfix3xTLS10, DefaultOpenVPN26TLS12, DefaultDovecot23TLS12, DefaultDovecotPre2315TLS1, DefaultDovecotUnknownTLS1:
		return value, nil
	default:
		return "", errors.New("unknown TLS configuration default basis")
	}
}

func (value *DefaultBasis) UnmarshalText(data []byte) error {
	parsed, err := ParseDefaultBasis(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

func ParseDimension(raw string) (Dimension, error) {
	value := Dimension(raw)
	switch value {
	case DimensionGroups, DimensionProtocols, DimensionDHParam:
		return value, nil
	default:
		return "", errors.New("unknown TLS configuration dimension")
	}
}

func (value *Dimension) UnmarshalText(data []byte) error {
	parsed, err := ParseDimension(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}
func (value *ValueSource) UnmarshalText(data []byte) error {
	parsed, err := ParseValueSource(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}
