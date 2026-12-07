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
	SoftwareNginx                  Software      = "nginx"
	SoftwareApache                 Software      = "apache"
	SoftwareHAProxy                Software      = "haproxy"
	SoftwareOpenSSL                Software      = "openssl-cnf"
	SoftwarePostfix                Software      = "postfix"
	SoftwareDovecot                Software      = "dovecot"
	SoftwareOpenVPN                Software      = "openvpn"
	SoftwareSSHClient              Software      = "ssh-client"
	ScopeGlobal                    Scope         = "global"
	ScopeHTTP                      Scope         = "http"
	ScopeServer                    Scope         = "server"
	ScopeBind                      Scope         = "bind"
	ScopeMandatory                 Scope         = "mandatory"
	ScopeClient                    Scope         = "client"
	ScopeSystemDefault             Scope         = "system-default"
	ValueExplicit                  ValueSource   = "explicit"
	ValueDefault                   ValueSource   = "default"
	ValueSystemDefault             ValueSource   = "system-default"
	DirectiveInclude               Directive     = "include"
	DirectiveIncludeOptional       Directive     = "IncludeOptional"
	DirectiveSSLProtocols          Directive     = "ssl_protocols"
	DirectiveSSLECDHCurve          Directive     = "ssl_ecdh_curve"
	DirectiveSSLConfCommand        Directive     = "ssl_conf_command"
	DirectiveSSLCertificate        Directive     = "ssl_certificate"
	DirectiveSSLDHParam            Directive     = "ssl_dhparam"
	DirectiveSSLProtocol           Directive     = "SSLProtocol"
	DirectiveSSLOpenSSLConfCmd     Directive     = "SSLOpenSSLConfCmd"
	DirectiveSSLCertificateFile    Directive     = "SSLCertificateFile"
	DirectiveBindCurves            Directive     = "curves"
	DirectiveHAProxyBindCurves     Directive     = "ssl-default-bind-curves"
	DirectiveHAProxyBindOptions    Directive     = "ssl-default-bind-options"
	DirectiveHAProxyCiphersuites   Directive     = "ssl-default-bind-ciphersuites"
	DirectiveHAProxyBind           Directive     = "bind"
	DirectiveSSLMinVer             Directive     = "ssl-min-ver"
	DirectiveGroups                Directive     = "Groups"
	DirectiveMinProtocol           Directive     = "MinProtocol"
	DirectiveProtocol              Directive     = "Protocol"
	DirectiveDHParameters          Directive     = "DHParameters"
	DirectiveOpenSSLConf           Directive     = "openssl_conf"
	DirectiveSSLConf               Directive     = "ssl_conf"
	DirectiveSystemDefault         Directive     = "system_default"
	DirectiveCipherString          Directive     = "CipherString"
	DirectiveCiphersuites          Directive     = "Ciphersuites"
	DirectiveCurves                Directive     = "Curves"
	DirectiveMaxProtocol           Directive     = "MaxProtocol"
	DirectiveServerRoot            Directive     = "ServerRoot"
	DirectiveCRTBase               Directive     = "crt-base"
	DirectiveCABase                Directive     = "ca-base"
	DirectiveCAFile                Directive     = "ca-file"
	DirectiveSSLDHParamFile        Directive     = "ssl-dh-param-file"
	DirectiveUnknown               Directive     = "unknown"
	OpenSSLStandaloneSystemDefault               = "__system_default__"
	DefaultNginxOldestSupported    DefaultBasis  = "nginx_1_23_4_oldest_supported"
	DefaultApacheBuildDependent    DefaultBasis  = "apache_build_dependent"
	DefaultHAProxy32MinTLS12       DefaultBasis  = "haproxy_3_2_min_tls12"
	DefaultOpenSSLNoSystemDefault  DefaultBasis  = "openssl_no_system_default"
	DimensionGroups                Dimension     = "groups"
	DimensionProtocols             Dimension     = "protocols"
	DimensionDHParam               Dimension     = "dhparam"
	HAProxyNoSSLv3                 HAProxyOption = "no-sslv3"
	HAProxyNoTLSv10                HAProxyOption = "no-tlsv10"
	HAProxyNoTLSv11                HAProxyOption = "no-tlsv11"
	HAProxyNoTLSv12                HAProxyOption = "no-tlsv12"
	HAProxyNoTLSv13                HAProxyOption = "no-tlsv13"
	HAProxyForceSSLv3              HAProxyOption = "force-sslv3"
	HAProxyForceTLSv10             HAProxyOption = "force-tlsv10"
	HAProxyForceTLSv11             HAProxyOption = "force-tlsv11"
	HAProxyForceTLSv12             HAProxyOption = "force-tlsv12"
	HAProxyForceTLSv13             HAProxyOption = "force-tlsv13"
	HAProxySSLMinVersion           HAProxyOption = "ssl-min-ver"
	HAProxySSLMaxVersion           HAProxyOption = "ssl-max-ver"
)

var knownDirectives = []Directive{DirectiveInclude, DirectiveIncludeOptional, DirectiveSSLProtocols, DirectiveSSLECDHCurve, DirectiveSSLConfCommand, DirectiveSSLCertificate, DirectiveSSLDHParam, DirectiveSSLProtocol, DirectiveSSLOpenSSLConfCmd, DirectiveSSLCertificateFile, DirectiveBindCurves, DirectiveHAProxyBind, DirectiveHAProxyBindCurves, DirectiveHAProxyBindOptions, DirectiveHAProxyCiphersuites, DirectiveSSLMinVer, DirectiveGroups, DirectiveMinProtocol, DirectiveProtocol, DirectiveMaxProtocol, DirectiveDHParameters, DirectiveOpenSSLConf, DirectiveSSLConf, DirectiveSystemDefault, DirectiveCipherString, DirectiveCiphersuites, DirectiveCurves, DirectiveServerRoot, DirectiveCRTBase, DirectiveCABase, DirectiveCAFile, DirectiveSSLDHParamFile}

var errUnknownDirective = errors.New("unknown TLS configuration directive")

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
	Software                 Software
	Scope                    Scope
	Groups                   []catalog.Group
	GroupsScope              Scope
	GroupsSource             ValueSource
	MinVersion               catalog.TLSVersion
	VersionScope             Scope
	VersionSrc               ValueSource
	CertPaths                []string
	CAPaths                  []string
	DHParamPaths             []string
	DHParamBits              int
	DHParamScope             Scope
	Unresolved               []Directive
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
	ContextsSkippedNonTLS    int
	NoTLSContexts            bool
	ServerRoot               string
	CRTBase                  string
	CABase                   string
	DefaultBasis             DefaultBasis
}

type Include struct {
	Path      string
	Optional  bool
	Scope     Scope
	Context   int
	Inherited Observation
	Section   string
}

// ParseConfig parses the bounded directive subset shared by host TLS config
// formats. Includes are returned as names for the caller to resolve safely.
func ParseConfig(data []byte, software Software) (Observation, []Include, error) {
	return ParseConfigWithSystemDefault(data, software, "")
}

func ParseConfigWithSystemDefault(data []byte, software Software, inheritedSystemDefault string) (Observation, []Include, error) {
	return ParseConfigWithState(data, software, inheritedSystemDefault, "")
}

func ParseConfigWithState(data []byte, software Software, inheritedSystemDefault, initialSection string) (Observation, []Include, error) {
	return parseConfigFlat(data, software, inheritedSystemDefault, initialSection)
}

func parseConfigFlat(data []byte, software Software, inheritedSystemDefault, initialSection string) (Observation, []Include, error) {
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
	var haproxyGlobalOptions []string
	if software == SoftwareApache {
		obs.ServerContexts = 1
	}
	if inheritedSystemDefault == OpenSSLStandaloneSystemDefault || inheritedSystemDefault != "" && section == inheritedSystemDefault {
		currentScope = ScopeSystemDefault
		obs.OpenSSLSystemDefaultSeen = true
	}
	directives := 0
	if strings.Count(string(data), "\n")+1 > 10000 {
		obs.Complete = false
		return obs, nil, errors.New("configuration line limit exceeded")
	}
	lines := strings.Split(string(data), "\n")
	if software == SoftwareNginx {
		var tokenizeErr error
		lines, tokenizeErr = nginxStatements(data)
		if tokenizeErr != nil {
			obs.Complete = false
			return obs, nil, tokenizeErr
		}
	}
	obs.LineCount = len(lines)
	for _, raw := range lines {
		if len(raw) > 64<<10 {
			obs.Complete = false
			return obs, nil, errors.New("configuration line limit exceeded")
		}
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		if software == SoftwareOpenSSL && strings.HasPrefix(line, string(OpenSSLInclude)) {
			fields := strings.Fields(line)
			var include string
			switch {
			case len(fields) == 2:
				include = fields[1]
			case len(fields) == 3 && fields[1] == "=":
				include = fields[2]
			}
			if include == "" {
				unresolved(&obs, DirectiveInclude)
				continue
			}
			includes = append(includes, snapshotInclude(obs, strings.Trim(include, "\""), false, currentScope, -1, section))
			continue
		}
		if software == SoftwareOpenSSL && strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			currentScope = ScopeGlobal
			if inheritedSystemDefault == OpenSSLStandaloneSystemDefault && section == "" || inheritedSystemDefault != "" && inheritedSystemDefault != OpenSSLStandaloneSystemDefault && section == inheritedSystemDefault || systemDefaultRef != "" && section == systemDefaultRef {
				obs.OpenSSLSystemDefaultSeen = true
				currentScope = ScopeSystemDefault
			}
			continue
		}
		comment := strings.IndexByte(line, '#')
		if comment >= 0 {
			line = strings.TrimSpace(line[:comment])
		}
		if software == SoftwareOpenSSL {
			if comment = strings.IndexByte(line, ';'); comment >= 0 {
				line = strings.TrimSpace(line[:comment])
			}
		}
		if line == "" {
			continue
		}
		if software == SoftwareNginx {
			if strings.HasSuffix(line, "{") {
				block := strings.TrimSpace(strings.TrimSuffix(line, "{"))
				blocks = append(blocks, block)
				keyword, _ := ParseNginxKeyword(block)
				if keyword == NginxBlockHTTP {
					currentScope = ScopeHTTP
				} else if keyword == NginxBlockServer {
					currentScope = ScopeServer
					obs.ServerContexts++
				}
				continue
			}
			if line == "}" {
				if len(blocks) > 0 {
					blocks = blocks[:len(blocks)-1]
				}
				currentScope = ScopeGlobal
				for _, block := range blocks {
					keyword, _ := ParseNginxKeyword(block)
					if keyword == NginxBlockServer {
						currentScope = ScopeServer
					} else if keyword == NginxBlockHTTP && currentScope != ScopeServer {
						currentScope = ScopeHTTP
					}
				}
				continue
			}
		}
		if software == SoftwareApache {
			keyword, opening := apacheTag(line)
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
			fields := strings.Fields(line)
			var keyword HAProxyKeyword
			if len(fields) > 0 {
				keyword, _ = ParseHAProxyKeyword(fields[0])
			}
			if keyword == HAProxySectionGlobal || keyword == HAProxySectionDefaults {
				currentScope = ScopeGlobal
				continue
			}
			if keyword == HAProxySectionFrontend || keyword == HAProxySectionListen {
				currentScope = ScopeServer
				continue
			}
			if keyword == HAProxyKeywordBind {
				currentScope = ScopeBind
				obs.ServerContexts++
			}
		}
		line = strings.TrimSuffix(line, ";")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		directives++
		obs.DirectiveCount = directives
		if directives > 10000 {
			obs.Complete = false
			return obs, includes, errors.New("directive limit exceeded")
		}
		key, values := fields[0], fields[1:]
		if software == SoftwareNginx && (strings.EqualFold(key, nginxListenDirective) && (containsString(values, string(NginxListenerTLS)) || containsString(values, string(NginxListenerQUIC))) || isNonGradingDirective(software, key) && len(values) > 0 && strings.EqualFold(values[0], "on")) {
			obs.TLSContext = true
		}
		if software == SoftwareApache && strings.EqualFold(key, string(ApacheSSLEngine)) && len(values) > 0 && strings.EqualFold(values[0], "on") {
			obs.TLSContext = true
		}
		if software == SoftwareOpenSSL {
			pair := strings.SplitN(line, "=", 2)
			if len(pair) != 2 {
				continue
			}
			key = strings.TrimSpace(pair[0])
			values = strings.Fields(strings.TrimSpace(pair[1]))
			refValue := ""
			if len(values) > 0 {
				refValue = strings.ToLower(strings.Trim(values[0], "\""))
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
			if hasPlaceholder(strings.Join(values, " ")) {
				directive := DirectiveGroups
				if strings.EqualFold(key, string(DirectiveMinProtocol)) || strings.EqualFold(key, string(OpenSSLTLSMinProtocol)) {
					directive = DirectiveMinProtocol
					obs.VersionSrc = ValueExplicit
				} else {
					obs.GroupsSource = ValueExplicit
				}
				unresolved(&obs, directive)
				continue
			}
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
		}
		apacheConfCommand := software == SoftwareApache && strings.EqualFold(key, string(DirectiveSSLOpenSSLConfCmd))
		var apacheCommand Directive
		if apacheConfCommand {
			if len(values) < 2 {
				unresolved(&obs, DirectiveSSLOpenSSLConfCmd)
				obs.GroupsSource = ValueExplicit
				obs.VersionSrc = ValueExplicit
				continue
			}
			command, commandErr := ParseApacheKeyword(values[0])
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
			default:
				if commandErr == nil {
					continue
				}
				continue
			}
			key = string(apacheCommand)
			values = values[1:]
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
			if containsString(values, string(HAProxyKeywordSSL)) {
				obs.TLSContext = true
			}
			if version, configured := haproxyMinimum(haproxyGlobalOptions, options); configured {
				if version == "" {
					unresolved(&obs, DirectiveSSLMinVer)
					obs.VersionSrc, obs.VersionScope = ValueExplicit, ScopeBind
				} else {
					obs.MinVersion, obs.VersionSrc, obs.VersionScope = version, ValueExplicit, ScopeBind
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
			if d != "" && (software != SoftwareOpenSSL || d == DirectiveOpenSSLConf || d == DirectiveSSLConf || d == DirectiveSystemDefault || currentScope == ScopeSystemDefault) {
				unresolved(&obs, d)
			}
			if software == SoftwareOpenSSL && currentScope == ScopeSystemDefault && directiveErr != nil {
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
			}
			unresolved(&obs, directive)
			continue
		}
		switch directive {
		case DirectiveHAProxyBindOptions:
			if software == SoftwareHAProxy {
				haproxyGlobalOptions = append([]string(nil), values...)
				if version, configured := haproxyMinimum(values); configured {
					if version == "" {
						unresolved(&obs, DirectiveSSLMinVer)
						obs.VersionSrc, obs.VersionScope = ValueExplicit, currentScope
					} else {
						obs.MinVersion, obs.VersionSrc, obs.VersionScope = version, ValueExplicit, currentScope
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
			includes = append(includes, snapshotInclude(obs, values[0], false, currentScope, -1, section))
		case DirectiveIncludeOptional:
			includes = append(includes, snapshotInclude(obs, values[0], true, currentScope, -1, section))
		case DirectiveSSLECDHCurve, DirectiveHAProxyBindCurves, DirectiveBindCurves, DirectiveGroups, DirectiveCurves:
			if strings.EqualFold(value, string(NginxValueAuto)) || strings.EqualFold(value, string(DirectiveSystemDefault)) {
				obs.GroupsSource = ValueSystemDefault
				obs.GroupsScope = currentScope
				continue
			}
			parseGroups(&obs, value, ValueExplicit)
		case DirectiveSSLConfCommand:
			handled := false
			command, _ := ParseNginxKeyword(values[0])
			if len(values) >= 2 && (command == NginxCommandGroups || command == NginxCommandCurves) {
				parseGroups(&obs, strings.Join(values[1:], " "), ValueExplicit)
				handled = true
			}
			if len(values) >= 2 && command == NginxCommandMinProtocol {
				setMin(&obs, values[1], ValueExplicit)
				handled = true
			}
			if len(values) >= 2 && command == NginxCommandProtocol {
				parseProtocolCommand(&obs, values[1:])
				handled = true
			}
			_ = handled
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
	if systemDefaultRef != "" {
		obs.OpenSSLSystemDefaultRef = systemDefaultRef
	} else {
		obs.OpenSSLSystemDefaultRef = inheritedSystemDefault
	}
	return obs, includes, nil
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
			placeholder, lastDollar, tokenStart = false, false, true
		case '{':
			if lastDollar {
				current.WriteByte(c)
				placeholder = true
				lastDollar = false
				continue
			}
			flush(" {")
			depth++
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

func hasPlaceholder(value string) bool {
	return strings.Contains(value, "${") || strings.Contains(value, "$") || strings.Contains(value, "%{")
}

func PlainStatement(statement string, software Software) bool {
	if software == SoftwareHAProxy {
		if comment := strings.IndexByte(statement, '#'); comment >= 0 {
			statement = statement[:comment]
		}
	}
	return !strings.ContainsAny(statement, "\"'\\$") && !strings.Contains(statement, "%{")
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
	keyword, _ := ParseApacheKeyword(fields[0])
	return keyword, opening
}

func haproxyMinimum(optionSets ...[]string) (catalog.TLSVersion, bool) {
	versions := []catalog.TLSVersion{catalog.VersionTLS10, catalog.VersionTLS11, catalog.VersionTLS12, catalog.VersionTLS13}
	enabled := map[catalog.TLSVersion]bool{}
	for _, version := range versions {
		enabled[version] = true
	}
	var minimum, maximum catalog.TLSVersion
	configured := false
	for _, options := range optionSets {
		setHasForce := false
		for _, raw := range options {
			option, err := ParseHAProxyOption(raw)
			if err == nil && (option == HAProxyForceSSLv3 || option == HAProxyForceTLSv10 || option == HAProxyForceTLSv11 || option == HAProxyForceTLSv12 || option == HAProxyForceTLSv13) {
				setHasForce = true
				break
			}
		}
		if setHasForce {
			for _, version := range versions {
				enabled[version] = false
			}
		}
		for i := 0; i < len(options); i++ {
			option, err := ParseHAProxyOption(options[i])
			if err != nil {
				continue
			}
			configured = true
			switch option {
			case HAProxySSLMinVersion, HAProxySSLMaxVersion:
				if i+1 >= len(options) {
					return "", true
				}
				version, versionErr := catalog.ParseTLSVersion(options[i+1])
				if versionErr != nil {
					return "", true
				}
				if option == HAProxySSLMinVersion {
					minimum = version
				} else {
					maximum = version
				}
				i++
			case HAProxyNoTLSv10:
				enabled[catalog.VersionTLS10] = false
			case HAProxyNoTLSv11:
				enabled[catalog.VersionTLS11] = false
			case HAProxyNoTLSv12:
				enabled[catalog.VersionTLS12] = false
			case HAProxyNoTLSv13:
				enabled[catalog.VersionTLS13] = false
			case HAProxyForceTLSv10, HAProxyForceTLSv11, HAProxyForceTLSv12, HAProxyForceTLSv13:
				version := catalog.VersionTLS10
				switch option {
				case HAProxyForceTLSv11:
					version = catalog.VersionTLS11
				case HAProxyForceTLSv12:
					version = catalog.VersionTLS12
				case HAProxyForceTLSv13:
					version = catalog.VersionTLS13
				}
				enabled[version] = true
			case HAProxyForceSSLv3:
			case HAProxyNoSSLv3:
			}
		}
	}
	if minimum != "" {
		for _, version := range versions {
			if version < minimum {
				enabled[version] = false
			}
		}
	}
	if maximum != "" {
		for _, version := range versions {
			if version > maximum {
				enabled[version] = false
			}
		}
	}
	for _, version := range versions {
		if enabled[version] {
			return version, configured
		}
	}
	if configured {
		return "", true
	}
	return "", false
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
func appendUnique(dst []Directive, value Directive) []Directive {
	for _, old := range dst {
		if old == value {
			return dst
		}
	}
	return append(dst, value)
}

func snapshotInclude(obs Observation, includePath string, optional bool, scope Scope, context int, section string) Include {
	obs.Groups = append([]catalog.Group(nil), obs.Groups...)
	obs.CertPaths = append([]string(nil), obs.CertPaths...)
	obs.CAPaths = append([]string(nil), obs.CAPaths...)
	obs.DHParamPaths = append([]string(nil), obs.DHParamPaths...)
	obs.Unresolved = append([]Directive(nil), obs.Unresolved...)
	obs.Unparsed = append([]Directive(nil), obs.Unparsed...)
	return Include{Path: includePath, Optional: optional, Scope: scope, Context: context, Inherited: obs, Section: section}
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
			if operator != '-' && operator != '!' {
				active[catalog.VersionTLS10] = true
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
			case NginxCommandGroups, NginxCommandCurves:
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
	case ScopeGlobal, ScopeServer, ScopeBind, ScopeMandatory, ScopeClient, ScopeSystemDefault:
		return Scope(raw), nil
	}
	return "", errors.New("unknown TLS configuration scope")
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
