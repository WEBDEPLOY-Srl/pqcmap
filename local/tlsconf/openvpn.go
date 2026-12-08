// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"bytes"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

// OpenVPNDirective names the configuration directives the OpenVPN parser
// reads. Option names are matched exactly (OpenVPN compares them with
// strcmp); a leading "--" is accepted as in the OpenVPN configuration reader.
type OpenVPNDirective string

// OpenVPNKeyword names the closed value tokens of those directives.
type OpenVPNKeyword string

// TLSCryptMode records which control-channel wrapper a configuration sets.
type TLSCryptMode string

const (
	OpenVPNTLSVersionMin   OpenVPNDirective = "tls-version-min"
	OpenVPNTLSGroups       OpenVPNDirective = "tls-groups"
	OpenVPNECDHCurve       OpenVPNDirective = "ecdh-curve"
	OpenVPNTLSCiphersuites OpenVPNDirective = "tls-ciphersuites"
	OpenVPNDataCiphers     OpenVPNDirective = "data-ciphers"
	OpenVPNTLSCrypt        OpenVPNDirective = "tls-crypt"
	OpenVPNTLSCryptV2      OpenVPNDirective = "tls-crypt-v2"
	OpenVPNTLSAuth         OpenVPNDirective = "tls-auth"
	OpenVPNCert            OpenVPNDirective = "cert"
	OpenVPNDH              OpenVPNDirective = "dh"
	OpenVPNConfig          OpenVPNDirective = "config"
	OpenVPNCD              OpenVPNDirective = "cd"
	OpenVPNTLSServer       OpenVPNDirective = "tls-server"
	OpenVPNTLSClient       OpenVPNDirective = "tls-client"
	OpenVPNServer          OpenVPNDirective = "server"
	OpenVPNServerBridge    OpenVPNDirective = "server-bridge"
	OpenVPNClient          OpenVPNDirective = "client"

	OpenVPNVersion10   OpenVPNKeyword = "1.0"
	OpenVPNVersion11   OpenVPNKeyword = "1.1"
	OpenVPNVersion12   OpenVPNKeyword = "1.2"
	OpenVPNVersion13   OpenVPNKeyword = "1.3"
	OpenVPNOrHighest   OpenVPNKeyword = "or-highest"
	OpenVPNBlockConn   OpenVPNKeyword = "connection"
	OpenVPNBlockTLSC   OpenVPNKeyword = OpenVPNKeyword(OpenVPNTLSCrypt)
	OpenVPNBlockTLSCV2 OpenVPNKeyword = OpenVPNKeyword(OpenVPNTLSCryptV2)
	OpenVPNBlockAuth   OpenVPNKeyword = OpenVPNKeyword(OpenVPNTLSAuth)
	OpenVPNBlockDH     OpenVPNKeyword = OpenVPNKeyword(OpenVPNDH)

	// TLSCryptAbsent means an OpenVPN TLS context sets neither tls-crypt nor
	// tls-crypt-v2. The zero value means "not applicable".
	TLSCryptAbsent TLSCryptMode = "not-set"
	TLSCryptV1     TLSCryptMode = "tls-crypt"
	TLSCryptV2     TLSCryptMode = "tls-crypt-v2"

	DirectiveOpenVPNTLSVersionMin Directive = Directive(OpenVPNTLSVersionMin)
	DirectiveOpenVPNTLSGroups     Directive = Directive(OpenVPNTLSGroups)
	DirectiveOpenVPNECDHCurve     Directive = Directive(OpenVPNECDHCurve)
	DirectiveOpenVPNTLSCrypt      Directive = Directive(OpenVPNTLSCrypt)
	DirectiveOpenVPNCert          Directive = Directive(OpenVPNCert)
	DirectiveOpenVPNDH            Directive = Directive(OpenVPNDH)
	DirectiveOpenVPNConfig        Directive = Directive(OpenVPNConfig)
	DirectiveOpenVPNTLSServer     Directive = Directive(OpenVPNTLSServer)
	DirectiveOpenVPNTLSClient     Directive = Directive(OpenVPNTLSClient)
	DirectiveOpenVPNServer        Directive = Directive(OpenVPNServer)
	DirectiveOpenVPNClient        Directive = Directive(OpenVPNClient)

	DefaultOpenVPN26TLS12 DefaultBasis = "openvpn_2_6_min_tls12"
)

const (
	openVPNOptionLead = "--"
	openVPNBlockClose = "</"
	openVPNBlockEnd   = ">"
)

// ErrConfigInlineBlock reports an inline <tag> block that never closes.
var ErrConfigInlineBlock = errors.New("unterminated inline configuration block")

var openVPNDirectives = []OpenVPNDirective{
	OpenVPNTLSVersionMin, OpenVPNTLSGroups, OpenVPNECDHCurve, OpenVPNTLSCiphersuites, OpenVPNDataCiphers,
	OpenVPNTLSCrypt, OpenVPNTLSCryptV2, OpenVPNTLSAuth, OpenVPNCert, OpenVPNDH, OpenVPNConfig, OpenVPNCD,
	OpenVPNTLSServer, OpenVPNTLSClient, OpenVPNServer, OpenVPNServerBridge, OpenVPNClient,
}

// ParseOpenVPNDirective matches a directive name exactly.
func ParseOpenVPNDirective(raw string) (OpenVPNDirective, error) {
	return parseTypedExact(raw, openVPNDirectives)
}

func (v *OpenVPNDirective) UnmarshalText(data []byte) error {
	parsed, err := ParseOpenVPNDirective(string(data))
	if err == nil {
		*v = parsed
	}
	return err
}

func (v *TLSCryptMode) UnmarshalText(data []byte) error {
	parsed, err := parseTypedExact(string(data), []TLSCryptMode{TLSCryptAbsent, TLSCryptV1, TLSCryptV2})
	if err == nil {
		*v = parsed
	}
	return err
}

type openVPNToken struct {
	text   string
	quoted bool
}

type openVPNLine struct {
	tokens []openVPNToken
	// hazard marks escapes, single quotes, adjacent quoting, variable
	// syntax or a comment character inside a token: shapes this parser does
	// not evaluate.
	hazard bool
}

// openVPNTokenize splits one statement the way the OpenVPN reader does for
// plain input: whitespace separates tokens, a token starting with # or ;
// begins a comment, and a double-quoted token may hold whitespace.
func openVPNTokenize(statement string) openVPNLine {
	var line openVPNLine
	for i := 0; i < len(statement); {
		c := statement[i]
		if c == ' ' || c == '\t' || c == '\r' {
			i++
			continue
		}
		if c == '#' || c == ';' {
			break
		}
		if c == '"' {
			end := strings.IndexByte(statement[i+1:], '"')
			if end < 0 {
				line.hazard = true
				line.tokens = append(line.tokens, openVPNToken{text: statement[i+1:], quoted: true})
				break
			}
			text := statement[i+1 : i+1+end]
			i += end + 2
			if strings.ContainsAny(text, "\\'") || openVPNVariable(text) || i < len(statement) && statement[i] != ' ' && statement[i] != '\t' && statement[i] != '\r' {
				line.hazard = true
			}
			line.tokens = append(line.tokens, openVPNToken{text: text, quoted: true})
			continue
		}
		start := i
		for i < len(statement) && statement[i] != ' ' && statement[i] != '\t' && statement[i] != '\r' {
			i++
		}
		text := statement[start:i]
		if strings.ContainsAny(text, "\\'\"#;") || openVPNVariable(text) {
			line.hazard = true
		}
		line.tokens = append(line.tokens, openVPNToken{text: text})
	}
	return line
}

func openVPNUnquote(text string) string {
	return strings.NewReplacer("\\", "", "\"", "", "'", "").Replace(text)
}

func openVPNVariable(text string) bool {
	return strings.Contains(text, "$") || strings.Contains(text, "%{")
}

// openVPNDirectiveOf returns the exact directive named by the first token.
//
// Quotes and backslashes inside the first token are removed before matching,
// so a quoted or escaped activation or grade statement is still recognised
// and then fails closed as non-plain instead of being skipped.
func openVPNDirectiveOf(line openVPNLine) (OpenVPNDirective, bool) {
	if len(line.tokens) == 0 {
		return "", false
	}
	name := strings.TrimPrefix(openVPNUnquote(line.tokens[0].text), openVPNOptionLead)
	directive, err := ParseOpenVPNDirective(name)
	return directive, err == nil
}

func openVPNPathDirective(directive OpenVPNDirective) bool {
	switch directive {
	case OpenVPNTLSCrypt, OpenVPNTLSCryptV2, OpenVPNTLSAuth, OpenVPNCert, OpenVPNDH, OpenVPNConfig:
		return true
	default:
		return false
	}
}

// openVPNPlain reports whether a statement is in the evaluated subset: no
// hazard, and quoting only around the path token of a path directive.
func openVPNPlain(line openVPNLine, directive OpenVPNDirective) bool {
	if line.hazard {
		return false
	}
	for i, token := range line.tokens {
		if token.quoted && (i == 0 || !openVPNPathDirective(directive)) {
			return false
		}
	}
	return true
}

// OpenVPNPlainStatement is the PlainStatement rule for OpenVPN statements.
func OpenVPNPlainStatement(statement string) bool {
	line := openVPNTokenize(statement)
	directive, ok := openVPNDirectiveOf(line)
	if !ok {
		return !line.hazard
	}
	return openVPNPlain(line, directive)
}

// OpenVPNChangesDirectory reports whether a statement is a cd directive.
func OpenVPNChangesDirectory(statement string) bool {
	directive, ok := openVPNDirectiveOf(openVPNTokenize(statement))
	return ok && directive == OpenVPNCD
}

// OpenVPNIncludeStatement returns the file named by a config directive.
func OpenVPNIncludeStatement(statement string) (string, bool) {
	line := openVPNTokenize(statement)
	directive, ok := openVPNDirectiveOf(line)
	if !ok || directive != OpenVPNConfig {
		return "", false
	}
	if len(line.tokens) < 2 {
		return "", true
	}
	return line.tokens[1].text, true
}

// openVPNStatements returns the statements of an OpenVPN configuration with
// the bodies of inline <tag> blocks removed: certificates, keys and
// tls-crypt material are never copied into a string. The body of a
// <connection> block is kept because it holds ordinary directives.
func openVPNStatements(data []byte) ([]string, error) {
	if bytes.Count(data, []byte{'\n'})+1 > 10000 {
		return nil, ErrConfigLineLimit
	}
	var statements []string
	block := ""
	keepBody := false
	for len(data) > 0 {
		line := data
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			data = nil
		}
		line = bytes.TrimSuffix(line, []byte{'\r'})
		trimmed := bytes.TrimSpace(line)
		if block != "" {
			if string(trimmed) == openVPNBlockClose+block+openVPNBlockEnd {
				statements = append(statements, string(trimmed))
				block = ""
			} else if keepBody {
				statements = append(statements, string(line))
			}
		} else if name, ok := openVPNOpenTag(trimmed); ok {
			block, keepBody = name, name == string(OpenVPNBlockConn)
			statements = append(statements, string(trimmed))
		} else {
			statements = append(statements, string(line))
		}
		if len(statements) > maxConfigStatements {
			return nil, ErrConfigStatementLimit
		}
	}
	if block != "" {
		return nil, ErrConfigInlineBlock
	}
	return statements, nil
}

func openVPNOpenTag(trimmed []byte) (string, bool) {
	if len(trimmed) < 3 || trimmed[0] != '<' || trimmed[len(trimmed)-1] != '>' || trimmed[1] == '/' {
		return "", false
	}
	name := trimmed[1 : len(trimmed)-1]
	if bytes.ContainsAny(name, " \t<>") {
		return "", false
	}
	return string(name), true
}

type openVPNGroupSetting struct {
	set     bool
	groups  []catalog.Group
	unknown bool
	bad     bool
}

func (setting *openVPNGroupSetting) apply(line openVPNLine, directive OpenVPNDirective) {
	setting.set = true
	if !openVPNPlain(line, directive) || len(line.tokens) != 2 || line.tokens[1].text == "" {
		setting.bad = true
		return
	}
	setting.groups, setting.unknown = nil, false
	for _, name := range strings.Split(line.tokens[1].text, ":") {
		group, err := catalog.ParseGroup(name)
		if err != nil {
			setting.unknown = true
			continue
		}
		setting.groups = appendUniqueGroup(setting.groups, group)
	}
}

func openVPNVersion(raw string) (catalog.TLSVersion, bool) {
	switch OpenVPNKeyword(raw) {
	case OpenVPNVersion10:
		return catalog.VersionTLS10, true
	case OpenVPNVersion11:
		return catalog.VersionTLS11, true
	case OpenVPNVersion12:
		return catalog.VersionTLS12, true
	case OpenVPNVersion13:
		return catalog.VersionTLS13, true
	default:
		return "", false
	}
}

type openVPNState struct {
	serverSeen, clientSeen         bool
	activationBad                  Directive
	versionSet, versionBad         bool
	version                        catalog.TLSVersion
	groups, ecdh                   openVPNGroupSetting
	dhPath                         string
	dhNone, dhBad, dhInline        bool
	certPath                       string
	certBad                        bool
	cdSeen                         bool
	cryptV1, cryptV2, authSeen     bool
	cryptBad, connectionCrypt      bool
	includes                       []Include
	includeBad                     bool
	directives                     int
	unresolvedActivationDirectives []Directive
}

// parseOpenVPNConfig reads one OpenVPN configuration (statements already
// stripped of inline block bodies) into a single TLS context. Later
// statements win, as in OpenVPN; an unresolved statement stays unresolved.
func parseOpenVPNConfig(data []byte, statements []string) (Observation, []Include, error) {
	obs := Observation{Software: SoftwareOpenVPN, Scope: ScopeGlobal, Complete: true, LineCount: len(statements)}
	if len(data) > 1<<20 || !utf8.Valid(data) || bytes.IndexByte(data, 0) >= 0 {
		obs.Complete = false
		return obs, nil, ErrConfigInput
	}
	if len(statements) > 10000 {
		obs.Complete = false
		return obs, nil, ErrConfigLineLimit
	}
	var state openVPNState
	block := ""
	for _, statement := range statements {
		if len(statement) > 64<<10 {
			obs.Complete = false
			return obs, nil, ErrConfigLineLimit
		}
		line := openVPNTokenize(statement)
		if len(line.tokens) == 0 {
			continue
		}
		state.directives++
		if state.directives > 10000 {
			obs.Complete = false
			return obs, nil, ErrDirectiveLimit
		}
		if block != "" {
			state.readBlockBody(&block, line, statement)
			continue
		}
		if name, ok := openVPNOpenTag([]byte(strings.TrimSpace(statement))); ok {
			block = name
			state.openBlock(name)
			continue
		}
		directive, ok := openVPNDirectiveOf(line)
		if !ok {
			continue
		}
		state.apply(directive, line)
	}
	if block != "" {
		obs.Complete = false
		return obs, nil, ErrConfigInlineBlock
	}
	obs.DirectiveCount = state.directives
	obs.CDSeen = state.cdSeen
	state.finish(&obs)
	return obs, state.includes, nil
}

func (state *openVPNState) openBlock(name string) {
	switch OpenVPNKeyword(name) {
	case OpenVPNBlockTLSC:
		state.cryptV1 = true
	case OpenVPNBlockTLSCV2:
		state.cryptV2 = true
	case OpenVPNBlockAuth:
		state.authSeen = true
	case OpenVPNBlockDH:
		state.dhInline = true
	}
}

// readBlockBody consumes one statement inside an inline block. Only the
// body of a <connection> block survives stripping; a TLS wrapper set there
// applies to one remote only, so it is not graded.
func (state *openVPNState) readBlockBody(block *string, line openVPNLine, statement string) {
	if strings.TrimSpace(statement) == openVPNBlockClose+*block+openVPNBlockEnd {
		*block = ""
		return
	}
	if OpenVPNKeyword(*block) != OpenVPNBlockConn {
		return
	}
	switch directive, _ := openVPNDirectiveOf(line); directive {
	case OpenVPNTLSCrypt, OpenVPNTLSCryptV2, OpenVPNTLSAuth:
		state.connectionCrypt = true
	}
}

func (state *openVPNState) apply(directive OpenVPNDirective, line openVPNLine) {
	plain := openVPNPlain(line, directive)
	switch directive {
	case OpenVPNTLSVersionMin:
		state.versionSet = true
		version, valid := openVPNVersion(tokenText(line, 1))
		extra := len(line.tokens) == 3 && OpenVPNKeyword(line.tokens[2].text) == OpenVPNOrHighest
		// With or-highest the library may fall back to its own maximum when it
		// does not know the requested version, so a TLS 1.3 floor is not
		// established; a floor of 1.2 or lower holds either way.
		if !plain || !valid || len(line.tokens) != 2 && !extra || extra && version == catalog.VersionTLS13 {
			state.versionBad = true
			return
		}
		state.version = version
	case OpenVPNTLSGroups:
		state.groups.apply(line, directive)
	case OpenVPNECDHCurve:
		state.ecdh.apply(line, directive)
	case OpenVPNTLSCrypt, OpenVPNTLSCryptV2:
		if !plain || len(line.tokens) < 2 || line.tokens[1].text == "" {
			state.cryptBad = true
		}
		if directive == OpenVPNTLSCrypt {
			state.cryptV1 = true
		} else {
			state.cryptV2 = true
		}
	case OpenVPNTLSAuth:
		state.authSeen = true
	case OpenVPNCert:
		if !plain || len(line.tokens) < 2 || line.tokens[1].text == "" {
			state.certBad = true
			return
		}
		state.certPath = line.tokens[1].text
	case OpenVPNDH:
		state.dhPath, state.dhNone = "", false
		if !plain || len(line.tokens) != 2 || line.tokens[1].text == "" {
			state.dhBad = true
			return
		}
		if prelude, err := catalog.ParsePrelude(line.tokens[1].text); err == nil && prelude == catalog.PreludeNone && !line.tokens[1].quoted {
			state.dhNone = true
			return
		}
		state.dhPath = line.tokens[1].text
	case OpenVPNConfig:
		if !plain || len(line.tokens) != 2 || line.tokens[1].text == "" {
			state.includeBad = true
			return
		}
		state.includes = append(state.includes, newInclude(line.tokens[1].text, false, ScopeGlobal, -1, "", ""))
	case OpenVPNCD:
		state.cdSeen = true
	case OpenVPNTLSServer, OpenVPNServer, OpenVPNServerBridge:
		state.activate(directive, plain, true)
	case OpenVPNTLSClient, OpenVPNClient:
		state.activate(directive, plain, false)
	}
}

func tokenText(line openVPNLine, index int) string {
	if index < len(line.tokens) {
		return line.tokens[index].text
	}
	return ""
}

func (state *openVPNState) activate(directive OpenVPNDirective, plain, server bool) {
	if !plain {
		state.activationBad = Directive(directive)
		state.unresolvedActivationDirectives = appendUnique(state.unresolvedActivationDirectives, Directive(directive))
	}
	if server {
		state.serverSeen = true
	} else {
		state.clientSeen = true
	}
}

func (state *openVPNState) finish(obs *Observation) {
	if state.includeBad {
		unresolved(obs, DirectiveInclude)
		obs.GroupsSource, obs.VersionSrc = ValueExplicit, ValueExplicit
		obs.Complete = false
		return
	}
	if !state.serverSeen && !state.clientSeen {
		obs.NoTLSContexts = true
		return
	}
	scope := ScopeServer
	if state.clientSeen && !state.serverSeen {
		scope = ScopeClient
	}
	context := Observation{
		Software:     SoftwareOpenVPN,
		Scope:        scope,
		TLSContext:   true,
		Complete:     true,
		GroupsSource: ValueDefault,
		GroupsScope:  scope,
		VersionSrc:   ValueDefault,
		VersionScope: scope,
		DefaultBasis: DefaultOpenVPN26TLS12,
		TLSCrypt:     TLSCryptAbsent,
	}
	state.protocols(&context, scope)
	state.groupSettings(&context, scope)
	if scope == ScopeServer {
		state.dhParameters(&context, scope)
	}
	state.certificate(&context, scope)
	state.tlsCrypt(&context, scope)
	if state.serverSeen && state.clientSeen || state.activationBad != "" {
		activation := state.activationBad
		if activation == "" {
			activation = DirectiveOpenVPNTLSServer
		}
		withholdAll(&context, activation, scope, true)
		context.Groups, context.MinVersion, context.DHParamBits, context.DHParamPaths = nil, "", 0, nil
		context.TLSStatusUnresolved = true
		for _, directive := range state.unresolvedActivationDirectives {
			context.Unresolved = appendUnique(context.Unresolved, directive)
		}
	}
	obs.Contexts = []Observation{context}
	obs.ServerContexts = 1
	obs.CertPaths = append(obs.CertPaths, context.CertPaths...)
	obs.DHParamPaths = append(obs.DHParamPaths, context.DHParamPaths...)
}

func (state *openVPNState) protocols(context *Observation, scope Scope) {
	switch {
	case state.versionBad:
		withholdDimension(context, DirectiveOpenVPNTLSVersionMin, scope, false, true, false)
	case state.versionSet:
		context.MinVersion, context.VersionSrc = state.version, ValueExplicit
	}
}

func (state *openVPNState) groupSettings(context *Observation, scope Scope) {
	setting, directive := state.groups, DirectiveOpenVPNTLSGroups
	switch {
	case state.groups.set && state.ecdh.set:
		// OpenVPN applies both; which one wins is not evaluated.
		withholdDimension(context, DirectiveOpenVPNECDHCurve, scope, true, false, false)
		return
	case state.ecdh.set:
		setting, directive = state.ecdh, DirectiveOpenVPNECDHCurve
	case !state.groups.set:
		return
	}
	if setting.bad {
		withholdDimension(context, directive, scope, true, false, false)
		return
	}
	context.GroupsSource = ValueExplicit
	if setting.unknown {
		context.UnknownGroups = true
		return
	}
	context.Groups = setting.groups
}

func (state *openVPNState) dhParameters(context *Observation, scope Scope) {
	switch {
	case state.dhBad || state.dhInline:
		withholdDimension(context, DirectiveOpenVPNDH, scope, false, false, true)
	case state.dhPath != "" && state.cdSeen && !strings.HasPrefix(state.dhPath, "/"):
		withholdDimension(context, DirectiveOpenVPNDH, scope, false, false, true)
	case state.dhPath != "":
		context.DHParamPaths = append(context.DHParamPaths, state.dhPath)
		context.DHParamScope = scope
	}
}

func (state *openVPNState) certificate(context *Observation, scope Scope) {
	switch {
	case state.certBad:
		unresolved(context, DirectiveOpenVPNCert)
	case state.certPath != "" && state.cdSeen && !strings.HasPrefix(state.certPath, "/"):
		unresolved(context, DirectiveOpenVPNCert)
	case state.certPath != "":
		context.CertPaths = append(context.CertPaths, state.certPath)
	}
}

// tlsCrypt records the control-channel wrapper. The 2.6 manual allows one
// combination: "On servers, [tls-crypt-v2] can be used together with the
// --tls-auth or --tls-crypt option", so a server may set tls-crypt-v2 with
// either one. Every other mix (a client with two wrappers, tls-auth with
// tls-crypt and no tls-crypt-v2, all three) is not covered by the manual and
// its effective wrapper cannot be established, so it is withheld, as is a
// wrapper set only inside a <connection> block (it covers one remote).
func (state *openVPNState) tlsCrypt(context *Observation, scope Scope) {
	modes := 0
	for _, set := range []bool{state.cryptV1, state.cryptV2, state.authSeen} {
		if set {
			modes++
		}
	}
	supportedMix := scope == ScopeServer && state.cryptV2 && modes == 2
	switch {
	case state.cryptBad || modes > 1 && !supportedMix || state.connectionCrypt:
		unresolved(context, DirectiveOpenVPNTLSCrypt)
		context.TLSCrypt = ""
	case state.cryptV2:
		context.TLSCrypt = TLSCryptV2
	case state.cryptV1:
		context.TLSCrypt = TLSCryptV1
	}
}
