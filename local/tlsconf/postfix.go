// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

type postfixSetting struct {
	value        string
	plain        bool
	keywordPlain bool
}

// PostfixVersion is an installed Postfix release read from the package
// database. The zero value means the release is unknown.
type PostfixVersion struct {
	Major, Minor int
	Known        bool
}

// ParsePostfixVersion reads the leading major.minor of a package version such
// as "3.10.5-1+deb13u1" or "1:3.10.5-1".
func ParsePostfixVersion(raw string) (PostfixVersion, bool) {
	if epoch, rest, ok := strings.Cut(raw, ":"); ok && epoch != "" && strings.Trim(epoch, "0123456789") == "" {
		raw = rest
	}
	majorPart, rest, ok := strings.Cut(raw, ".")
	if !ok {
		return PostfixVersion{}, false
	}
	minorPart := rest
	for i := 0; i < len(rest); i++ {
		if rest[i] < '0' || rest[i] > '9' {
			minorPart = rest[:i]
			break
		}
	}
	major, majorErr := strconv.Atoi(majorPart)
	minor, minorErr := strconv.Atoi(minorPart)
	if majorErr != nil || minorErr != nil {
		return PostfixVersion{}, false
	}
	return PostfixVersion{Major: major, Minor: minor, Known: true}, true
}

// Before reports whether v is an earlier release than other.
func (v PostfixVersion) Before(other PostfixVersion) bool {
	return v.before(other.Major, other.Minor)
}

func (v PostfixVersion) before(major, minor int) bool {
	return v.Major < major || v.Major == major && v.Minor < minor
}

// PostfixEnvironment is the installed software the configuration runs on, read
// from the package database. A zero version means it was not found.
type PostfixEnvironment struct {
	Postfix PostfixVersion
	OpenSSL PostfixVersion
}

// PostfixHybridBasis names the evidence a withheld hybrid group list lacked.
type PostfixHybridBasis string

const (
	PostfixBasisReleaseUnknown PostfixHybridBasis = "postfix release unknown"
	PostfixBasisReleaseOlder   PostfixHybridBasis = "postfix release older than 3.8"
	PostfixBasisOpenSSLUnknown PostfixHybridBasis = "openssl release unknown"
	PostfixBasisOpenSSLOlder   PostfixHybridBasis = "openssl release older than 3.5"
)

// hybridEvidence lists what is missing before hybrid group names can be
// graded. They need positive evidence of both a Postfix release of 3.8 or
// later and a linked OpenSSL of 3.5 or later (ML-KEM groups); an unknown
// release, compatibility_level and the base release number alone are not
// evidence.
func (e PostfixEnvironment) hybridEvidence() []PostfixHybridBasis {
	var missing []PostfixHybridBasis
	switch {
	case !e.Postfix.Known:
		missing = append(missing, PostfixBasisReleaseUnknown)
	case e.Postfix.before(3, 8):
		missing = append(missing, PostfixBasisReleaseOlder)
	}
	switch {
	case !e.OpenSSL.Known:
		missing = append(missing, PostfixBasisOpenSSLUnknown)
	case e.OpenSSL.before(3, 5):
		missing = append(missing, PostfixBasisOpenSSLOlder)
	}
	return missing
}

type postfixBasis struct {
	env PostfixEnvironment
}

func (b postfixBasis) hybridSupported() bool {
	return len(b.env.hybridEvidence()) == 0
}

func parsePostfixConfig(data []byte, lines []string) (Observation, error) {
	if postfixMasterFile(lines) {
		return ParsePostfixConfigWithMaster(nil, data)
	}
	return ParsePostfixConfigWithMaster(data, nil)
}

func ParsePostfixConfigWithMaster(mainData, masterData []byte) (Observation, error) {
	return ParsePostfixConfigWithEnvironment(mainData, masterData, PostfixEnvironment{})
}

// ParsePostfixConfigWithEnvironment parses main.cf and master.cf. The detected
// Postfix and OpenSSL releases decide whether hybrid groups are supported; an
// unknown release is never assumed to support them.
func ParsePostfixConfigWithEnvironment(mainData, masterData []byte, env PostfixEnvironment) (Observation, error) {
	mainLines := strings.Split(string(mainData), "\n")
	masterLines := strings.Split(string(masterData), "\n")
	obs := Observation{Software: SoftwarePostfix, Scope: ScopeGlobal, Complete: true, LineCount: len(mainLines) + len(masterLines)}
	if err := validatePostfixInput(mainData, mainLines); err != nil {
		obs.Complete = false
		return obs, err
	}
	if err := validatePostfixInput(masterData, masterLines); err != nil {
		obs.Complete = false
		return obs, err
	}
	base, directives := parsePostfixAssignments(mainLines)
	services, masterDirectives, err := parsePostfixMasterServices(masterLines)
	if err != nil {
		obs.Complete = false
		return obs, err
	}
	obs.DirectiveCount = directives + masterDirectives
	if obs.DirectiveCount > 10000 {
		obs.Complete = false
		return obs, ErrDirectiveLimit
	}
	basis := postfixBasis{env: env}
	if len(services) == 0 {
		services = []postfixService{{daemon: PostfixDaemonSMTPD}, {daemon: PostfixDaemonSMTP}}
	}
	for _, service := range services {
		settings := postfixSettings{base: base, overrides: service.overrides}
		obs.Contexts = append(obs.Contexts, postfixServiceContexts(settings, service, basis)...)
	}
	obs.NoTLSContexts = len(obs.Contexts) == 0
	obs.ServerContexts = len(obs.Contexts)
	seenCert, seenDH := map[string]bool{}, map[string]bool{}
	for _, context := range obs.Contexts {
		obs.CertPaths = appendPostfixPath(obs.CertPaths, seenCert, context.CertPaths...)
		obs.DHParamPaths = appendPostfixPath(obs.DHParamPaths, seenDH, context.DHParamPaths...)
	}
	return obs, nil
}

// postfixCompatibility returns the explicit, plain compatibility_level.
func postfixCompatibility(settings postfixSettings) (int, int, bool) {
	value := postfixLookup(settings, PostfixCompatibilityLevel)
	if !value.set || !value.ok {
		return 0, 0, false
	}
	majorPart, minorPart, _ := strings.Cut(value.text, ".")
	if minorPart == "" {
		minorPart = "0"
	}
	if i := strings.IndexByte(minorPart, '.'); i >= 0 {
		minorPart = minorPart[:i]
	}
	major, majorErr := strconv.Atoi(majorPart)
	minor, minorErr := strconv.Atoi(minorPart)
	return major, minor, majorErr == nil && minorErr == nil
}

func appendPostfixPath(paths []string, seen map[string]bool, values ...string) []string {
	for _, value := range values {
		if !seen[value] {
			paths = append(paths, value)
			seen[value] = true
		}
	}
	return paths
}

func validatePostfixInput(data []byte, lines []string) error {
	if len(data) > 1<<20 || !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		return ErrConfigInput
	}
	if len(lines) > 10000 {
		return ErrConfigLineLimit
	}
	for _, line := range lines {
		if len(line) > 64<<10 {
			return ErrConfigLineLimit
		}
	}
	return nil
}

// parsePostfixAssignments reads main.cf. Postfix treats only a line whose
// first non-blank character is "#" as a comment and treats any indented line
// as a continuation of the previous parameter; both rules are applied here,
// and parameter names are matched exactly.
func parsePostfixAssignments(lines []string) (map[string]postfixSetting, int) {
	settings := make(map[string]postfixSetting)
	directives := 0
	lastKey := ""
	for _, raw := range lines {
		raw = strings.TrimRight(raw, "\r")
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' {
			continue
		}
		if raw[0] == ' ' || raw[0] == '\t' {
			if lastKey != "" {
				setting := settings[lastKey]
				setting.plain, setting.keywordPlain = false, false
				settings[lastKey] = setting
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		lastKey = ""
		if !ok {
			continue
		}
		rawKey := strings.TrimSpace(key)
		if rawKey == "" {
			continue
		}
		name := rawKey
		keywordPlain := true
		known := false
		if directive, err := ParsePostfixDirective(CanonicalKeyword(rawKey, SoftwarePostfix)); err == nil {
			name = string(directive)
			keywordPlain = rawKey == name
			known = true
		}
		directives++
		value = strings.TrimSpace(value)
		plain := PlainStatement(line, SoftwarePostfix) && !postfixTrailingComment(value)
		settings[name] = postfixSetting{value: value, plain: plain, keywordPlain: keywordPlain && !postfixTrailingComment(value)}
		if known {
			lastKey = name
		}
	}
	return settings, directives
}

// postfixTrailingComment reports a "#" that starts a word. Postfix does not
// strip it, so the value cannot be read as a plain list.
func postfixTrailingComment(value string) bool {
	for i := 0; i < len(value); i++ {
		if value[i] == '#' && (i == 0 || value[i-1] == ' ' || value[i-1] == '\t') {
			return true
		}
	}
	return false
}

// postfixSettings layers a service's master.cf overrides over the shared
// main.cf settings without copying either.
type postfixSettings struct {
	base, overrides map[string]postfixSetting
}

func (s postfixSettings) get(name string) (postfixSetting, bool) {
	if setting, ok := s.overrides[name]; ok {
		return setting, true
	}
	setting, ok := s.base[name]
	return setting, ok
}

type postfixValue struct {
	text    string
	set, ok bool
}

// postfixLookup returns a setting's expanded value. ok is false when the
// setting exists but is not plain or does not resolve.
func postfixLookup(settings postfixSettings, directive PostfixDirective) postfixValue {
	setting, set := settings.get(string(directive))
	if !set {
		return postfixValue{ok: true}
	}
	value, resolved := expandPostfixValue(setting.value, settings)
	plain := setting.plain || setting.keywordPlain && postfixVariableExpansionIsPlain(setting.value, value, resolved)
	if !plain || !resolved {
		return postfixValue{set: true}
	}
	return postfixValue{text: strings.TrimSpace(value), set: true, ok: true}
}

func (v postfixValue) boolean() (value, valid bool) {
	switch {
	case strings.EqualFold(v.text, string(PostfixValueYes)):
		return true, true
	case strings.EqualFold(v.text, string(PostfixValueNo)):
		return false, true
	}
	return false, false
}

type postfixMode int

const (
	postfixModeNone postfixMode = iota
	postfixModeOpportunistic
	postfixModeMandatory
	postfixModeUncertain
)

// postfixServiceContexts yields the TLS contexts one master.cf service
// serves. An smtpd service uses exactly one protocol list: the mandatory list
// when TLS is enforced, the opportunistic list otherwise. An smtp client uses
// smtp_tls_protocols at level may and smtp_tls_mandatory_protocols above it.
func postfixServiceContexts(settings postfixSettings, service postfixService, basis postfixBasis) []Observation {
	if service.daemon == PostfixDaemonSMTPD {
		mode, cause := postfixServerMode(settings)
		if service.opaque {
			mode, cause = postfixModeUncertain, PostfixSMTPDSecurityLevel
		}
		switch mode {
		case postfixModeOpportunistic:
			return []Observation{postfixContext(settings, ScopeServer, PostfixSMTPDTLSProtocols, PostfixSMTPDTLSCertFile, PostfixSMTPDTLSDH1024ParamFile, basis)}
		case postfixModeMandatory:
			return []Observation{postfixContext(settings, ScopeMandatory, PostfixSMTPDMandatoryTLSProtocols, PostfixSMTPDTLSCertFile, PostfixSMTPDTLSDH1024ParamFile, basis)}
		case postfixModeUncertain:
			return []Observation{postfixUncertainContext(ScopeServer, cause)}
		}
		return nil
	}
	mode, cause := postfixClientMode(settings)
	if service.opaque {
		mode, cause = postfixModeUncertain, PostfixSMTPClientSecurityLevel
	}
	switch mode {
	case postfixModeOpportunistic:
		return []Observation{postfixContext(settings, ScopeClient, PostfixSMTPClientTLSProtocols, PostfixSMTPClientCertFile, "", basis)}
	case postfixModeMandatory:
		return []Observation{postfixContext(settings, ScopeClient, PostfixSMTPClientMandatoryTLS, PostfixSMTPClientCertFile, "", basis)}
	case postfixModeUncertain:
		return []Observation{postfixUncertainContext(ScopeClient, cause)}
	}
	return nil
}

func postfixUncertainContext(scope Scope, cause PostfixDirective) Observation {
	context := Observation{
		Software: SoftwarePostfix, Scope: scope, TLSContext: true, Complete: true,
		GroupsSource: ValueDefault, GroupsScope: scope, VersionSrc: ValueDefault, VersionScope: scope,
		DefaultBasis: DefaultPostfix3xTLS10,
	}
	markPostfixActivationUnresolved(&context, cause, scope)
	return context
}

func postfixContext(settings postfixSettings, scope Scope, protocol, cert, dh PostfixDirective, basis postfixBasis) Observation {
	context := Observation{
		Software:     SoftwarePostfix,
		Scope:        scope,
		TLSContext:   true,
		Complete:     true,
		GroupsSource: ValueDefault,
		GroupsScope:  scope,
		VersionSrc:   ValueDefault,
		VersionScope: scope,
		DefaultBasis: DefaultPostfix3xTLS10,
	}
	resolve := func(directive PostfixDirective, dimension Dimension) (string, bool) {
		value := postfixLookup(settings, directive)
		if !value.set {
			return "", false
		}
		if !value.ok {
			markPostfixUnresolved(&context, directive, scope, dimension)
			return "", false
		}
		return value.text, true
	}
	if value, ok := resolve(protocol, DimensionProtocols); ok {
		if version, valid := postfixMinimumVersion(value); valid {
			context.MinVersion = version
			context.VersionSrc = ValueExplicit
		} else {
			withholdDimension(&context, Directive(protocol), scope, false, true, false)
		}
	}
	postfixResolveGroups(settings, scope, basis, &context)
	if cert != "" {
		value := postfixLookup(settings, cert)
		switch {
		case value.set && !value.ok:
			// An unresolved path only skips the certificate handoff; the
			// protocol, group and DH grades do not depend on it.
			context.UnresolvedNonGrading = appendUnique(context.UnresolvedNonGrading, Directive(cert))
		case value.text != "" && !postfixValueIsNone(value.text):
			context.CertPaths = append(context.CertPaths, postfixPath(value.text))
		}
	}
	if dh != "" {
		if value, ok := resolve(dh, DimensionDHParam); ok && value != "" && !postfixValueIsNone(value) && value != string(PostfixValueAuto) {
			context.DHParamPaths = append(context.DHParamPaths, postfixPath(value))
			context.DHParamScope = scope
		}
	}
	return context
}

// postfixResolveGroups sets the key-exchange group list: the elliptic-curve
// list tls_eecdh_auto_curves plus, from Postfix 3.8 on OpenSSL 3, the
// finite-field list tls_ffdhe_auto_groups (default ffdhe2048 ffdhe3072; an
// explicitly empty value contributes none). smtpd_tls_eecdh_grade=strong or
// ultra replaces the auto curves with one fixed classical curve.
func postfixResolveGroups(settings postfixSettings, scope Scope, basis postfixBasis, context *Observation) {
	withhold := func(directive PostfixDirective) {
		markPostfixUnresolved(context, directive, scope, DimensionGroups)
	}
	if scope != ScopeClient {
		grade := postfixLookup(settings, PostfixSMTPDTLSEECDHGrade)
		if grade.set && !grade.ok {
			withhold(PostfixSMTPDTLSEECDHGrade)
			return
		}
		switch lower := strings.ToLower(grade.text); {
		case lower == "" || lower == string(PostfixValueAuto):
		case lower == string(PostfixGradeStrong) || lower == string(PostfixGradeUltra) || postfixValueIsNone(lower):
			context.GroupsSource = ValueExplicit
			return
		default:
			withhold(PostfixSMTPDTLSEECDHGrade)
			return
		}
	}
	curves := postfixLookup(settings, PostfixTLSEECDHAutoCurves)
	if !curves.set {
		return
	}
	if !curves.ok {
		withhold(PostfixTLSEECDHAutoCurves)
		return
	}
	if curves.text == "" {
		// Empty hands the choice to the OpenSSL configuration, which is not read.
		return
	}
	groups, valid := postfixGroups(curves.text)
	if !valid {
		context.UnknownGroups = true
		context.GroupsSource = ValueExplicit
		return
	}
	if postfixHasHybridName(curves.text) {
		if missing := basis.env.hybridEvidence(); len(missing) > 0 {
			context.HybridBasis = missing
			withhold(PostfixTLSEECDHAutoCurves)
			return
		}
	}
	if basis.hybridSupported() {
		ffdhe := postfixLookup(settings, PostfixTLSFFDHEAutoGroups)
		switch {
		case ffdhe.set && !ffdhe.ok:
			withhold(PostfixTLSFFDHEAutoGroups)
			return
		case !ffdhe.set:
			groups = append(groups, catalog.GroupFFDHE2048, catalog.GroupFFDHE3072)
		case ffdhe.text != "":
			extra, ok := postfixGroups(ffdhe.text)
			if !ok {
				context.UnknownGroups = true
				context.GroupsSource = ValueExplicit
				return
			}
			groups = append(groups, extra...)
		}
	}
	context.Groups = groups
	context.GroupsSource = ValueExplicit
}

func postfixHasHybridName(value string) bool {
	return strings.Contains(strings.ToLower(value), "mlkem")
}

func postfixValueIsNone(value string) bool {
	prelude, err := catalog.ParsePrelude(value)
	return err == nil && prelude == catalog.PreludeNone
}

// postfixServerMode applies the smtpd activation rules: an enforced service
// (level encrypt, smtpd_tls_wrappermode=yes, or no level and
// smtpd_enforce_tls=yes) uses the mandatory list; level may, or no level and
// smtpd_use_tls=yes, uses the opportunistic list; anything else has no TLS.
func postfixServerMode(settings postfixSettings) (postfixMode, PostfixDirective) {
	level := postfixLookup(settings, PostfixSMTPDSecurityLevel)
	if level.set && !level.ok {
		return postfixModeUncertain, PostfixSMTPDSecurityLevel
	}
	wrapper := postfixLookup(settings, PostfixSMTPDWrapperMode)
	wrapped, valid := wrapper.boolean()
	if wrapper.set && (!wrapper.ok || !valid) {
		return postfixModeUncertain, PostfixSMTPDWrapperMode
	}
	mode := postfixModeNone
	if level.text != "" {
		parsed, err := ParsePostfixSecurityLevel(level.text)
		switch {
		case err != nil || parsed == PostfixSecurityDANE:
			return postfixModeUncertain, PostfixSMTPDSecurityLevel
		case parsed == PostfixSecurityMay:
			mode = postfixModeOpportunistic
		case postfixMandatorySecurityLevel(parsed):
			// smtpd treats verify, secure and fingerprint as encrypt.
			mode = postfixModeMandatory
		}
	} else {
		var cause PostfixDirective
		var enforce, use bool
		for _, legacy := range []struct {
			directive PostfixDirective
			target    *bool
		}{{PostfixSMTPDEnforceTLS, &enforce}, {PostfixSMTPDUseTLS, &use}} {
			value := postfixLookup(settings, legacy.directive)
			enabled, valid := value.boolean()
			if value.set && (!value.ok || !valid) {
				cause = legacy.directive
				return postfixModeUncertain, cause
			}
			*legacy.target = enabled
		}
		switch {
		case enforce:
			mode = postfixModeMandatory
		case use:
			mode = postfixModeOpportunistic
		}
	}
	if wrapped {
		mode = postfixModeMandatory
	}
	return mode, PostfixSMTPDSecurityLevel
}

// postfixClientMode applies the smtp activation rules: level may uses
// smtp_tls_protocols; encrypt, verify, secure, fingerprint and dane use
// smtp_tls_mandatory_protocols. Without a level the deprecated
// smtp_enforce_tls and smtp_use_tls apply, then the compatibility_level
// default (may from 3.11).
func postfixClientMode(settings postfixSettings) (postfixMode, PostfixDirective) {
	level := postfixLookup(settings, PostfixSMTPClientSecurityLevel)
	if level.set && !level.ok {
		return postfixModeUncertain, PostfixSMTPClientSecurityLevel
	}
	if level.text != "" {
		parsed, err := ParsePostfixSecurityLevel(level.text)
		switch {
		case err != nil:
			return postfixModeUncertain, PostfixSMTPClientSecurityLevel
		case parsed == PostfixSecurityMay:
			return postfixModeOpportunistic, PostfixSMTPClientSecurityLevel
		case postfixMandatorySecurityLevel(parsed):
			return postfixModeMandatory, PostfixSMTPClientSecurityLevel
		}
		return postfixModeNone, PostfixSMTPClientSecurityLevel
	}
	for _, legacy := range []struct {
		directive PostfixDirective
		mode      postfixMode
	}{{PostfixSMTPEnforceTLS, postfixModeMandatory}, {PostfixSMTPUseTLS, postfixModeOpportunistic}} {
		value := postfixLookup(settings, legacy.directive)
		enabled, valid := value.boolean()
		if value.set && (!value.ok || !valid) {
			return postfixModeUncertain, legacy.directive
		}
		if enabled {
			return legacy.mode, legacy.directive
		}
	}
	if compat := postfixLookup(settings, PostfixCompatibilityLevel); compat.set {
		major, minor, ok := postfixCompatibility(settings)
		if !ok {
			return postfixModeUncertain, PostfixSMTPClientSecurityLevel
		}
		if major > 3 || major == 3 && minor >= 11 {
			return postfixModeOpportunistic, PostfixSMTPClientSecurityLevel
		}
	}
	return postfixModeNone, PostfixSMTPClientSecurityLevel
}

func postfixMandatorySecurityLevel(level PostfixSecurityLevel) bool {
	switch level {
	case PostfixSecurityEncrypt, PostfixSecurityVerify, PostfixSecuritySecure, PostfixSecurityDANE, PostfixSecurityFingerprint:
		return true
	default:
		return false
	}
}

func markPostfixActivationUnresolved(observation *Observation, directive PostfixDirective, scope Scope) {
	d := Directive(directive)
	withholdDimension(observation, d, scope, true, true, true)
	observation.Groups = nil
	observation.MinVersion = ""
	observation.DHParamBits = 0
	observation.DHParamPaths = nil
	observation.TLSContext = true
	observation.TLSConfigured = true
	observation.TLSStatusUnresolved = true
}

// postfixMaxServices bounds the smtp and smtpd services read from master.cf,
// and with them the contexts graded.
const postfixMaxServices = 256

type postfixService struct {
	daemon    PostfixDaemon
	overrides map[string]postfixSetting
	// opaque marks a service whose master.cf text cannot be read as plain
	// options (a trailing "#" word, which Postfix passes through as an argument).
	opaque bool
}

func postfixMasterFile(lines []string) bool {
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed[0] == '#' || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 8 {
			return false
		}
		switch PostfixKeyword(fields[1]) {
		case PostfixServiceInet, PostfixServiceUnix, PostfixServicePass, PostfixServiceUnixDgram:
			return true
		}
		return false
	}
	return false
}

func parsePostfixMasterServices(lines []string) ([]postfixService, int, error) {
	var services []postfixService
	var current *postfixService
	directiveCount := 0
	for _, raw := range lines {
		raw = strings.TrimRight(raw, "\r")
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}
		fields := strings.Fields(trimmed)
		indented := raw[0] == ' ' || raw[0] == '\t'
		if !indented {
			current = nil
			if len(fields) <= 7 || fields[7] != string(PostfixDaemonSMTP) && fields[7] != string(PostfixDaemonSMTPD) {
				continue
			}
			if len(services) >= postfixMaxServices {
				return nil, directiveCount, ErrPostfixServiceLimit
			}
			services = append(services, postfixService{daemon: PostfixDaemon(fields[7]), overrides: map[string]postfixSetting{}})
			current = &services[len(services)-1]
			fields = fields[8:]
		}
		if current == nil {
			continue
		}
		for _, field := range fields {
			if strings.HasPrefix(field, "#") {
				current.opaque = true
			}
		}
		postfixMasterOverrides(fields, current.overrides, &directiveCount)
	}
	return services, directiveCount, nil
}

// postfixMasterOverrides records every "-o name=value" parameter of a service,
// not only the TLS ones: a helper such as tls_floor that main.cf reads through
// $tls_floor must take the service's value when the value is expanded.
func postfixMasterOverrides(fields []string, overrides map[string]postfixSetting, directiveCount *int) {
	for i := 0; i < len(fields); i++ {
		if fields[i] != "-o" || i+1 >= len(fields) {
			continue
		}
		i++
		(*directiveCount)++
		option := fields[i]
		if strings.HasPrefix(option, "{") {
			// "-o { name = value }" is not read as a plain option: the
			// parameter is recorded non-plain, so every value that depends
			// on it, directly or through $name, is withheld.
			end := i
			for end < len(fields) && !strings.HasSuffix(fields[end], "}") {
				end++
			}
			if end >= len(fields) {
				end = len(fields) - 1
			}
			inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.Join(fields[i:end+1], " "), "{"), "}"))
			i = end
			if rawKey, value, ok := strings.Cut(inner, "="); ok {
				if key, valid := postfixOverrideName(strings.TrimSpace(rawKey)); valid {
					overrides[key] = postfixSetting{value: strings.TrimSpace(value)}
				}
			}
			continue
		}
		rawKey, value, hasValue := postfixMasterAssignment(option)
		keywordPlain := true
		if !hasValue && i+2 < len(fields) && fields[i+1] == "=" {
			rawKey, value, hasValue = option, fields[i+2], true
			i += 2
		}
		if !hasValue {
			if _, valid := postfixOverrideName(option); !valid {
				continue
			}
			rawKey, value, hasValue, keywordPlain = option, "", true, false
		}
		key, valid := postfixOverrideName(rawKey)
		if !valid {
			continue
		}
		overrides[key] = postfixSetting{value: value, plain: PlainStatement(key+" = "+value, SoftwarePostfix) && !postfixTrailingComment(value), keywordPlain: keywordPlain && rawKey == key}
	}
}

// postfixOverrideName accepts a Postfix parameter name: letters, digits and
// underscores, matched exactly. A name that needs quote or escape removal to
// match a graded parameter is returned as that parameter so the override is
// recorded (non-plain) instead of ignored.
func postfixOverrideName(raw string) (string, bool) {
	if key, known, _ := postfixCanonicalDirective(raw); known {
		return key, true
	}
	if raw == "" {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		if !isPostfixNameByte(raw[i]) {
			return "", false
		}
	}
	return raw, true
}

func postfixMasterAssignment(option string) (string, string, bool) {
	equal := strings.IndexByte(option, '=')
	if equal < 0 {
		return "", "", false
	}
	return option[:equal], option[equal+1:], true
}

// postfixCanonicalDirective matches the parameter name exactly; canonical is
// false when quotes or escapes had to be removed to match.
func postfixCanonicalDirective(raw string) (string, bool, bool) {
	directive, err := ParsePostfixDirective(CanonicalKeyword(raw, SoftwarePostfix))
	if err != nil {
		return "", false, false
	}
	key := string(directive)
	return key, true, raw == key
}

func postfixVariableExpansionIsPlain(raw, expanded string, resolved bool) bool {
	return resolved && strings.Contains(raw, "$") && !strings.ContainsAny(raw, "\\\"'") &&
		!strings.Contains(expanded, "$") && !strings.Contains(expanded, "%{")
}

func expandPostfixValue(value string, settings postfixSettings) (string, bool) {
	var out strings.Builder
	for i := 0; i < len(value); {
		if value[i] != '$' {
			out.WriteByte(value[i])
			i++
			continue
		}
		start := i + 1
		end := start
		if end < len(value) && value[end] == '{' {
			start++
			end = start
			for end < len(value) && value[end] != '}' {
				end++
			}
			if end == len(value) {
				return "", false
			}
			i = end + 1
		} else {
			for end < len(value) && isPostfixNameByte(value[end]) {
				end++
			}
			if start == end {
				return "", false
			}
			i = end
		}
		setting, ok := settings.get(value[start:end])
		if !ok || !setting.plain || strings.Contains(setting.value, "$") {
			return "", false
		}
		out.WriteString(setting.value)
	}
	return out.String(), true
}

func isPostfixNameByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9' || value == '_'
}

func markPostfixUnresolved(obs *Observation, directive PostfixDirective, scope Scope, dimension Dimension) {
	d := Directive(directive)
	if dimension == "" {
		obs.Unresolved = appendUnique(obs.Unresolved, d)
		return
	}
	withholdDimension(obs, d, scope, dimension == DimensionGroups, dimension == DimensionProtocols, dimension == DimensionDHParam)
}

func postfixPath(value string) string {
	value = strings.Trim(value, "\"'")
	if !strings.HasPrefix(value, "/") {
		value = path.Join("/etc/postfix", value)
	}
	return path.Clean(value)
}

func postfixGroups(value string) ([]catalog.Group, bool) {
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == ',' || r == ' ' || r == '\t' })
	groups := make([]catalog.Group, 0, len(parts))
	for _, part := range parts {
		group, err := catalog.ParseGroup(part)
		if err != nil {
			return nil, false
		}
		groups = append(groups, group)
	}
	return groups, len(groups) > 0
}

func postfixMinimumVersion(value string) (catalog.TLSVersion, bool) {
	parts := strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == ',' || r == ' ' || r == '\t' })
	if len(parts) == 0 {
		return "", false
	}
	var allowed []catalog.TLSVersion
	var minimum catalog.TLSVersion
	var maximum catalog.TLSVersion
	excluded := map[catalog.TLSVersion]bool{}
	for _, part := range parts {
		switch {
		case strings.HasPrefix(part, ">="):
			version, err := catalog.ParseTLSVersion(strings.TrimPrefix(part, ">="))
			if err != nil {
				return "", false
			}
			if minimum == "" || postfixVersionOrder(version) > postfixVersionOrder(minimum) {
				minimum = version
			}
			continue
		case strings.HasPrefix(part, "<="):
			version, err := catalog.ParseTLSVersion(strings.TrimPrefix(part, "<="))
			if err != nil {
				return "", false
			}
			if maximum == "" || postfixVersionOrder(version) < postfixVersionOrder(maximum) {
				maximum = version
			}
			continue
		case strings.HasPrefix(part, "!"):
			token := strings.TrimPrefix(part, "!")
			if strings.EqualFold(token, string(ApacheProtocolSSLv2)) || strings.EqualFold(token, string(ApacheProtocolSSLv3)) {
				continue
			}
			version, err := catalog.ParseTLSVersion(token)
			if err != nil {
				return "", false
			}
			excluded[version] = true
			continue
		case strings.EqualFold(part, string(ApacheProtocolAll)):
			continue
		}
		version, err := catalog.ParseTLSVersion(part)
		if err != nil {
			return "", false
		}
		allowed = append(allowed, version)
	}
	// The effective minimum is the lowest enabled version, not the first
	// listed one: "TLSv1.3, TLSv1" enables TLS 1.0.
	for _, version := range []catalog.TLSVersion{catalog.VersionTLS10, catalog.VersionTLS11, catalog.VersionTLS12, catalog.VersionTLS13} {
		order := postfixVersionOrder(version)
		if len(allowed) > 0 && !slices.Contains(allowed, version) {
			continue
		}
		if minimum != "" && order < postfixVersionOrder(minimum) || maximum != "" && order > postfixVersionOrder(maximum) || excluded[version] {
			continue
		}
		return version, true
	}
	return "", false
}

func postfixVersionOrder(version catalog.TLSVersion) int {
	switch version {
	case catalog.VersionTLS10:
		return 10
	case catalog.VersionTLS11:
		return 11
	case catalog.VersionTLS12:
		return 12
	case catalog.VersionTLS13:
		return 13
	default:
		return 0
	}
}
