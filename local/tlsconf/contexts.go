// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"errors"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

const maxConfigBlockDepth = 64
const maxConfigStatements = 10000

var errUnbalancedApacheContext = errors.New("unbalanced Apache context")
var errConfigBlockDepth = ErrConfigBlockDepth

// configBlock retains lexical parentage. Include-expanded statements are part
// of the block where they appeared; the evaluator visits this tree once.
type configBlock struct {
	header                string
	statements            []string
	children              []*configBlock
	parent                *configBlock
	conditionalUnresolved bool
	conditionalActivation bool
	activationUnresolved  bool
}

func nginxTree(data []byte) (*configBlock, error) {
	statements, err := nginxStatements(data)
	if err != nil {
		return nil, err
	}
	return nginxTreeStatements(statements)
}

func nginxTreeStatements(statements []string) (*configBlock, error) {
	root := &configBlock{}
	stack := []*configBlock{root}
	for _, statement := range statements {
		if statement == "}" {
			if len(stack) == 1 {
				return nil, errUnbalancedNginxContext
			}
			stack = stack[:len(stack)-1]
			continue
		}
		if strings.HasSuffix(statement, " {") {
			parent := stack[len(stack)-1]
			if len(stack) > maxConfigBlockDepth {
				return nil, errConfigBlockDepth
			}
			block := &configBlock{header: statement, parent: parent}
			if !PlainStatement(statement, SoftwareNginx) {
				header := strings.TrimSpace(strings.TrimSuffix(statement, " {"))
				fields := strings.Fields(header)
				if len(fields) > 0 {
					keyword, _ := ParseNginxKeyword(CanonicalKeyword(fields[0], SoftwareNginx))
					if keyword != "" {
						block.conditionalUnresolved = true
						block.conditionalActivation = true
					}
				}
			}
			parent.children = append(parent.children, block)
			stack = append(stack, block)
			continue
		}
		stack[len(stack)-1].statements = append(stack[len(stack)-1].statements, statement)
	}
	if len(stack) != 1 {
		return nil, errUnbalancedNginxContext
	}
	return root, nil
}

func apacheTree(data []byte) (*configBlock, error) {
	return apacheTreeStatements(strings.Split(string(data), "\n"))
}

func apacheTreeStatements(statements []string) (*configBlock, error) {
	root := &configBlock{}
	stack := []*configBlock{root}
	if len(statements) > maxConfigStatements {
		return nil, ErrConfigStatementLimit
	}
	for _, line := range statements {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			stack[len(stack)-1].statements = append(stack[len(stack)-1].statements, line)
			continue
		}
		keyword, opening := apacheTag(line)
		if keyword == "" || !strings.HasPrefix(trimmed, "<") {
			stack[len(stack)-1].statements = append(stack[len(stack)-1].statements, line)
			continue
		}
		if opening {
			if keyword == ApacheTagVirtualHost {
				for _, block := range stack[1:] {
					if apacheBlockKeyword(block.header) == ApacheTagVirtualHost {
						return nil, errNestedApacheVirtualHost
					}
				}
			}
			if len(stack) > maxConfigBlockDepth {
				return nil, errConfigBlockDepth
			}
			parent := stack[len(stack)-1]
			nonPlainHeader := keyword != "" && !PlainStatement(line, SoftwareApache)
			block := &configBlock{
				header:                line,
				parent:                parent,
				activationUnresolved:  keyword == ApacheTagVirtualHost && nonPlainHeader,
				conditionalUnresolved: isApacheConditional(keyword) && nonPlainHeader,
				conditionalActivation: isApacheConditional(keyword) && nonPlainHeader,
			}
			parent.children = append(parent.children, block)
			stack = append(stack, block)
			continue
		}
		if len(stack) == 1 || apacheBlockKeyword(stack[len(stack)-1].header) != keyword {
			return nil, errUnbalancedApacheContext
		}
		block := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if keyword == ApacheTagIfModule && positiveSSLIfModule(block.header) {
			parent := stack[len(stack)-1]
			for childIndex, child := range parent.children {
				if child == block {
					parent.children = append(parent.children[:childIndex], parent.children[childIndex+1:]...)
					break
				}
			}
			parent.statements = append(parent.statements, block.statements...)
			for _, child := range block.children {
				child.parent = parent
				parent.children = append(parent.children, child)
			}
		} else if isApacheConditional(keyword) {
			parent := stack[len(stack)-1]
			unresolved, activation := apacheConditionalHazard(block)
			if unresolved {
				parent.conditionalUnresolved = true
				parent.conditionalActivation = parent.conditionalActivation || activation
			}
			for childIndex, child := range parent.children {
				if child == block {
					parent.children = append(parent.children[:childIndex], parent.children[childIndex+1:]...)
					break
				}
			}
			parent.statements = append(parent.statements, block.statements...)
			for _, child := range block.children {
				child.parent = parent
				parent.children = append(parent.children, child)
			}
		} else {
			block.statements = append(block.statements, line)
		}
	}
	if len(stack) > 1 {
		if apacheBlockKeyword(stack[len(stack)-1].header) == ApacheTagVirtualHost {
			return nil, errUnclosedApacheVirtualHost
		}
		return nil, errUnbalancedApacheContext
	}
	return root, nil
}

func apacheBlockKeyword(header string) ApacheKeyword {
	keyword, _ := apacheTag(header)
	return keyword
}

func apacheClosingTag(header string) string {
	trimmed := strings.TrimSpace(header)
	if !strings.HasPrefix(trimmed, "<") {
		return ""
	}
	name := strings.TrimLeft(strings.TrimPrefix(trimmed, "<"), "/")
	fields := strings.Fields(name)
	if len(fields) == 0 {
		return ""
	}
	return "</" + fields[0] + ">"
}

type treeFrame struct {
	block        *configBlock
	state        Observation
	commands     commandSummary
	scope        Scope
	family       NginxKeyword
	contextIndex int
}

type commandEffect struct {
	command    Directive
	scope      Scope
	groups     []catalog.Group
	unknown    bool
	minVersion catalog.TLSVersion
	dhPaths    []string
	unresolved bool
}

type commandSummary struct {
	groups      commandEffect
	groupsSet   bool
	protocol    commandEffect
	protocolSet bool
	dh          commandEffect
	dhSet       bool
}

func treeContextsFromStatements(statements []string, software Software, systemDefault, initialSection string) ([]Observation, error) {
	var root *configBlock
	var err error
	if software == SoftwareNginx {
		root, err = nginxTreeStatements(statements)
	} else {
		root, err = apacheTreeStatements(statements)
	}
	if err != nil {
		return nil, err
	}
	initial := Observation{Software: software, Scope: ScopeGlobal, Complete: true}
	rootLocal, _, err := parseTreeBlock(root, software, systemDefault, initialSection)
	if err != nil {
		return nil, err
	}
	rootLocal.Scope = ScopeGlobal
	applyConditionalHazard(&rootLocal, root)
	rootState := inheritBlockState(initial, rootLocal, ScopeGlobal, "")
	rootCommands := mergeConfCommands(commandSummary{}, rootLocal, software)
	rootEffective := applyTreeConfCommands(rootState, rootCommands)
	stack := []treeFrame{{block: root, state: rootState, commands: rootCommands, scope: ScopeGlobal, contextIndex: -1}}
	var contexts []Observation
	if software == SoftwareApache {
		contexts = append(contexts, rootEffective)
		stack[0].contextIndex = 0
	}
	for len(stack) > 0 {
		last := len(stack) - 1
		frame := stack[last]
		stack = stack[:last]
		children := frame.block.children
		for childIndex := len(children) - 1; childIndex >= 0; childIndex-- {
			child := children[childIndex]
			scope, family := childScope(child, software, frame.scope, frame.family)
			local, _, parseErr := parseTreeBlock(child, software, systemDefault, initialSection)
			if parseErr != nil {
				return nil, parseErr
			}
			local.Scope = scope
			local.ContextFamily = family
			applyConditionalHazard(&local, child)
			if child.activationUnresolved {
				withholdAll(&local, DirectiveUnknown, scope, true)
			}
			effective := inheritBlockState(frame.state, local, scope, family)
			commands := mergeConfCommands(frame.commands, local, software)
			gradedState := applyTreeConfCommands(effective, commands)
			contextIndex := frame.contextIndex
			isContext := software == SoftwareNginx && scope == ScopeServer && nginxBlockKeyword(child.header) == NginxBlockServer || software == SoftwareApache && scope == ScopeServer && apacheBlockKeyword(child.header) == ApacheTagVirtualHost
			if isContext {
				contextIndex = len(contexts)
				contexts = append(contexts, gradedState)
			}
			if software == SoftwareApache && invalidApacheContext(apacheBlockKeyword(child.header)) && contextIndex >= 0 && hasGradeState(local) {
				contexts[contextIndex].Unparsed = appendUnique(contexts[contextIndex].Unparsed, DirectiveUnknown)
			}
			stack = append(stack, treeFrame{block: child, state: effective, commands: commands, scope: scope, family: family, contextIndex: contextIndex})
		}
	}
	return contexts, nil
}

func parseTreeBlock(block *configBlock, software Software, systemDefault, initialSection string) (Observation, []Include, error) {
	lines := make([]string, 0, len(block.statements)+2)
	if block.header != "" {
		lines = append(lines, block.header)
	}
	lines = append(lines, block.statements...)
	if software == SoftwareNginx && block.header != "" {
		lines = append(lines, "}")
	}
	return parseConfigFlatStatementsMode([]byte(strings.Join(lines, "\n")), software, systemDefault, initialSection, lines, false)
}

func mergeConfCommands(inherited commandSummary, own Observation, software Software) commandSummary {
	local := summarizeConfCommands(own.ConfCommands)
	if !own.ConfCommandsSet {
		return inherited
	}
	if software == SoftwareNginx {
		return local
	}
	if local.groupsSet {
		inherited.groups, inherited.groupsSet = local.groups, true
	}
	if local.protocolSet {
		inherited.protocol, inherited.protocolSet = local.protocol, true
	}
	if local.dhSet {
		inherited.dh, inherited.dhSet = local.dh, true
	}
	return inherited
}

func summarizeConfCommands(commands []ConfCommand) commandSummary {
	var summary commandSummary
	for _, command := range commands {
		effect := commandEffect{command: command.Command, scope: command.Scope}
		if len(command.Values) == 0 || hasPlaceholder(strings.Join(command.Values, " ")) {
			effect.unresolved = true
		} else {
			parsed := Observation{Software: SoftwareNginx, Scope: command.Scope, Complete: true}
			switch command.Command {
			case DirectiveGroups, DirectiveCurves:
				parseGroups(&parsed, strings.Join(command.Values, " "), ValueExplicit)
				effect.groups = parsed.Groups
				effect.unknown = parsed.UnknownGroups
			case DirectiveMinProtocol:
				setMin(&parsed, command.Values[0], ValueExplicit)
				effect.minVersion = parsed.MinVersion
			case DirectiveProtocol:
				parseProtocolCommand(&parsed, command.Values)
				effect.minVersion = parsed.MinVersion
			case DirectiveDHParameters:
				effect.dhPaths = []string{command.Values[0]}
			case DirectiveECDHParameters:
				effect.unresolved = true
			}
			effect.unresolved = effect.unresolved || len(parsed.Unresolved) > 0
		}
		switch command.Command {
		case DirectiveGroups, DirectiveCurves, DirectiveECDHParameters:
			summary.groups, summary.groupsSet = effect, true
		case DirectiveMinProtocol, DirectiveProtocol:
			summary.protocol, summary.protocolSet = effect, true
		case DirectiveDHParameters:
			summary.dh, summary.dhSet = effect, true
		}
	}
	return summary
}

func applyTreeConfCommands(native Observation, commands commandSummary) Observation {
	effective := native
	effective.Unresolved = append([]Directive(nil), native.Unresolved...)
	effective.Unparsed = append([]Directive(nil), native.Unparsed...)
	contextScope := native.Scope
	if commands.groupsSet {
		effect := commands.groups
		effective.GroupsSource, effective.GroupsScope = ValueExplicit, effect.scope
		if effect.unresolved {
			unresolved(&effective, effect.command)
		} else {
			effective.Groups, effective.UnknownGroups = effect.groups, effect.unknown
		}
	}
	if commands.protocolSet {
		effect := commands.protocol
		effective.VersionSrc, effective.VersionScope = ValueExplicit, effect.scope
		if effect.unresolved {
			unresolved(&effective, effect.command)
		} else {
			effective.MinVersion = effect.minVersion
		}
	}
	if commands.dhSet {
		effect := commands.dh
		effective.DHParamScope = effect.scope
		if effect.unresolved {
			unresolved(&effective, effect.command)
		} else {
			effective.DHParamPaths = effect.dhPaths
		}
	}
	effective.Scope = contextScope
	return effective
}

func childScope(block *configBlock, software Software, inherited Scope, family NginxKeyword) (Scope, NginxKeyword) {
	if software == SoftwareNginx {
		keyword := nginxBlockKeyword(block.header)
		switch keyword {
		case NginxBlockHTTP, NginxBlockStream, NginxBlockMail:
			return Scope(keyword), keyword
		case NginxBlockServer:
			return ScopeServer, family
		default:
			return inherited, family
		}
	}
	keyword := apacheBlockKeyword(block.header)
	if keyword == ApacheTagVirtualHost {
		return ScopeServer, family
	}
	return inherited, family
}

func nginxBlockKeyword(header string) NginxKeyword {
	header = strings.TrimSpace(strings.TrimSuffix(header, " {"))
	fields := strings.Fields(header)
	if len(fields) == 0 {
		return ""
	}
	keyword, _ := ParseNginxKeyword(CanonicalKeyword(fields[0], SoftwareNginx))
	return keyword
}

func inheritBlockState(parent, own Observation, scope Scope, family NginxKeyword) Observation {
	effective := parent
	effective.Software = own.Software
	effective.Scope = scope
	effective.ContextFamily = family
	effective.Complete = parent.Complete && own.Complete
	effective.DirectiveCount = own.DirectiveCount
	effective.LineCount = own.LineCount
	if own.GroupsSource != "" {
		effective.Groups = append([]catalog.Group(nil), own.Groups...)
		effective.GroupsSource, effective.GroupsScope = own.GroupsSource, scope
		effective.UnknownGroups = own.UnknownGroups
	}
	if own.VersionSrc != "" {
		effective.MinVersion = own.MinVersion
		effective.VersionSrc, effective.VersionScope = own.VersionSrc, scope
		effective.ApacheProtocolRelative = own.ApacheProtocolRelative
	}
	if own.DHParamScope != "" || len(own.DHParamPaths) > 0 {
		effective.DHParamPaths = append([]string(nil), own.DHParamPaths...)
		effective.DHParamScope = scope
	}
	effective.CertPaths = append(effective.CertPaths, own.CertPaths...)
	effective.CAPaths = append(effective.CAPaths, own.CAPaths...)
	effective.Unresolved = inheritedIssues(parent.Unresolved, own, false)
	effective.Unparsed = inheritedIssues(parent.Unparsed, own, true)
	for _, issue := range own.Unresolved {
		effective.Unresolved = appendUnique(effective.Unresolved, issue)
	}
	for _, issue := range own.Unparsed {
		effective.Unparsed = appendUnique(effective.Unparsed, issue)
	}
	effective.TLSListenerEnabled = parent.TLSListenerEnabled || own.TLSListenerEnabled
	if own.TLSConfigured {
		effective.TLSConfigured = true
		effective.TLSContext = own.TLSContext || own.TLSListenerEnabled
		effective.TLSStatusUnresolved = own.TLSStatusUnresolved
	} else {
		effective.TLSContext = parent.TLSContext || own.TLSListenerEnabled
		effective.TLSConfigured = parent.TLSConfigured
		effective.TLSStatusUnresolved = parent.TLSStatusUnresolved || own.TLSStatusUnresolved
	}
	effective.ServerGroupsSet = own.ServerGroupsSet
	effective.ServerGroupDirective = own.ServerGroupDirective
	effective.ServerVersionsSet = own.ServerVersionsSet
	effective.ServerVersionDirective = own.ServerVersionDirective
	effective.ServerRoot = own.ServerRoot
	effective.CRTBase = own.CRTBase
	effective.CABase = own.CABase
	return effective
}

func inheritedIssues(parent []Directive, own Observation, unparsed bool) []Directive {
	issues := append([]Directive(nil), parent...)
	if own.GroupsSource != "" || own.VersionSrc != "" || own.DHParamScope != "" {
		filtered := issues[:0]
		for _, issue := range issues {
			if issue == DirectiveUnknown || issue == DirectiveInclude || issue == DirectiveOpenSSLConf || issue == DirectiveSSLConf || issue == DirectiveSystemDefault || issue == DirectiveSSLOpenSSLConfCmd {
				filtered = append(filtered, issue)
				continue
			}
			if own.GroupsSource != "" && (issue == DirectiveGroups || issue == DirectiveCurves || issue == DirectiveSSLECDHCurve || issue == DirectiveBindCurves || issue == DirectiveHAProxyBindCurves || issue == DirectiveSSLConfCommand || issue == DirectiveECDHParameters) {
				continue
			}
			if own.VersionSrc != "" && (issue == DirectiveSSLProtocol || issue == DirectiveSSLProtocols || issue == DirectiveMinProtocol || issue == DirectiveProtocol || issue == DirectiveSSLMinVer || issue == DirectiveSSLConfCommand) {
				continue
			}
			if own.DHParamScope != "" && (issue == DirectiveDHParameters || issue == DirectiveSSLDHParam) {
				continue
			}
			filtered = append(filtered, issue)
		}
		issues = filtered
	}
	if !unparsed && own.TLSConfigured {
		filtered := issues[:0]
		for _, issue := range issues {
			if issue != DirectiveSSLEngine {
				filtered = append(filtered, issue)
			}
		}
		issues = filtered
	}
	return issues
}

func hasGradeState(observation Observation) bool {
	return observation.GroupsSource != "" || observation.VersionSrc != "" || observation.DHParamScope != "" || len(observation.Unresolved) > 0 || len(observation.Unparsed) > 0
}

func isApacheConditional(keyword ApacheKeyword) bool {
	switch keyword {
	case ApacheTagIfModule, ApacheTagIfDefine, ApacheTagIfVersion, ApacheTagIfFile, ApacheTagIfDirective, ApacheTagIfSection:
		return true
	default:
		return false
	}
}

func positiveSSLIfModule(header string) bool {
	if !PlainStatement(header, SoftwareApache) {
		return false
	}
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(header), ">"))
	fields := strings.Fields(strings.TrimPrefix(trimmed, "<"))
	if len(fields) != 2 || strings.HasPrefix(fields[1], "!") {
		return false
	}
	tag, err := ParseApacheKeyword(CanonicalKeyword(fields[0], SoftwareApache))
	if err != nil || tag != ApacheTagIfModule {
		return false
	}
	module, err := ParseApacheKeyword(CanonicalKeyword(fields[1], SoftwareApache))
	if err != nil {
		return false
	}
	return module == ApacheModuleModSSL || module == ApacheModuleSSLModule || module == ApacheModuleModSSLBare
}

func apacheConditionalHazard(block *configBlock) (bool, bool) {
	hazard, activation := block.conditionalUnresolved, block.conditionalActivation
	var stack []*configBlock
	stack = append(stack, block)
	for len(stack) > 0 {
		last := len(stack) - 1
		current := stack[last]
		stack = stack[:last]
		if current.activationUnresolved || apacheBlockKeyword(current.header) == ApacheTagVirtualHost {
			hazard, activation = true, true
		}
		for _, line := range current.statements {
			fields := strings.Fields(strings.TrimSpace(line))
			if len(fields) == 0 {
				continue
			}
			keyword, err := ParseApacheDirective(CanonicalKeyword(fields[0], SoftwareApache))
			if err != nil {
				continue
			}
			switch keyword {
			case ApacheSSLEngine:
				hazard, activation = true, true
			case ApacheSSLProtocol, ApacheSSLOpenSSLConfCmd, ApacheSSLCertificateFile, ApacheInclude, ApacheIncludeOptional, ApacheServerRoot:
				hazard = true
				if keyword == ApacheInclude || keyword == ApacheIncludeOptional || keyword == ApacheServerRoot {
					activation = true
				}
			}
		}
		stack = append(stack, current.children...)
	}
	return hazard, activation
}

func applyConditionalHazard(observation *Observation, block *configBlock) {
	if !block.conditionalUnresolved {
		return
	}
	withholdAll(observation, DirectiveUnknown, observation.Scope, block.conditionalActivation)
}

func invalidApacheContext(keyword ApacheKeyword) bool {
	switch keyword {
	case ApacheTagDirectory, ApacheTagDirectoryMatch, ApacheTagLocation, ApacheTagLocationMatch, ApacheTagFiles, ApacheTagFilesMatch, ApacheTagProxy, ApacheTagProxyMatch:
		return true
	default:
		return false
	}
}

type haproxyDefaultsBlock struct {
	lines []string
}

type haproxySectionBlock struct {
	header   string
	lines    []string
	defaults *haproxyDefaultsBlock
}

type haproxyVersionOptions struct {
	minimum, maximum catalog.TLSVersion
	disabled         [4]bool
	configured       bool
	unresolved       bool
	scope            Scope
}

func (options *haproxyVersionOptions) apply(tokens []string, scope Scope) {
	versions := [...]catalog.TLSVersion{catalog.VersionTLS10, catalog.VersionTLS11, catalog.VersionTLS12, catalog.VersionTLS13}
	index := func(version catalog.TLSVersion) int {
		for i, candidate := range versions {
			if candidate == version {
				return i
			}
		}
		return -1
	}
	for i := 0; i < len(tokens); i++ {
		option, err := ParseHAProxyOption(tokens[i])
		if err != nil {
			continue
		}
		options.configured = true
		options.scope = scope
		switch option {
		case HAProxySSLMinVersion, HAProxySSLMaxVersion:
			if i+1 >= len(tokens) {
				options.unresolved = true
				continue
			}
			version, parseErr := catalog.ParseTLSVersion(tokens[i+1])
			if parseErr != nil {
				options.unresolved = true
			} else if option == HAProxySSLMinVersion {
				options.minimum = version
			} else {
				options.maximum = version
			}
			i++
		case HAProxyForceSSLv3, HAProxyForceTLSv10, HAProxyForceTLSv11, HAProxyForceTLSv12, HAProxyForceTLSv13:
			version := catalog.VersionTLS10
			switch option {
			case HAProxyForceTLSv11:
				version = catalog.VersionTLS11
			case HAProxyForceTLSv12:
				version = catalog.VersionTLS12
			case HAProxyForceTLSv13:
				version = catalog.VersionTLS13
			}
			options.minimum, options.maximum = version, version
		case HAProxyNoTLSv10, HAProxyNoTLSv11, HAProxyNoTLSv12, HAProxyNoTLSv13:
			version := catalog.VersionTLS10
			switch option {
			case HAProxyNoTLSv11:
				version = catalog.VersionTLS11
			case HAProxyNoTLSv12:
				version = catalog.VersionTLS12
			case HAProxyNoTLSv13:
				version = catalog.VersionTLS13
			}
			if at := index(version); at >= 0 {
				options.disabled[at] = true
			}
		}
	}
}

func (options haproxyVersionOptions) minimumEnabled() (catalog.TLSVersion, bool) {
	versions := [...]catalog.TLSVersion{catalog.VersionTLS10, catalog.VersionTLS11, catalog.VersionTLS12, catalog.VersionTLS13}
	for i, version := range versions {
		if (options.minimum == "" || version >= options.minimum) && (options.maximum == "" || version <= options.maximum) && !options.disabled[i] {
			return version, options.configured
		}
	}
	return "", options.configured
}

func haproxyContextObservations(statements []string, systemDefault, initialSection string) ([]Observation, error) {
	type section struct {
		header   string
		lines    []string
		defaults *haproxyDefaultsBlock
	}
	var global []string
	var defaults *haproxyDefaultsBlock
	var defaultBlocks []*haproxyDefaultsBlock
	var sections []section
	var active *section
	globalActive, defaultsActive := false, false
	for _, line := range statements {
		fields, _ := haproxyTokens(strings.TrimSpace(line))
		keyword := HAProxyKeyword("")
		if len(fields) > 0 {
			keyword, _ = ParseHAProxyKeyword(CanonicalKeyword(fields[0], SoftwareHAProxy))
		}
		switch keyword {
		case HAProxySectionGlobal:
			active = nil
			globalActive, defaultsActive = true, false
			global = append(global, line)
		case HAProxySectionDefaults:
			active = nil
			globalActive, defaultsActive = false, true
			defaults = &haproxyDefaultsBlock{lines: []string{line}}
			defaultBlocks = append(defaultBlocks, defaults)
		case HAProxySectionFrontend, HAProxySectionListen, HAProxySectionBackend:
			sections = append(sections, section{header: line, defaults: defaults})
			active = &sections[len(sections)-1]
			globalActive, defaultsActive = false, false
		default:
			if active != nil {
				active.lines = append(active.lines, line)
			} else if defaultsActive {
				defaults.lines = append(defaults.lines, line)
			} else if globalActive {
				global = append(global, line)
			}
		}
	}
	globalObs, err := parseHAProxyLines(global, systemDefault, initialSection)
	if err != nil {
		return nil, err
	}
	globalOptions := haproxySectionVersionOptions(global, ScopeGlobal)
	defaultObservations := make(map[*haproxyDefaultsBlock]Observation, len(defaultBlocks))
	defaultOptions := make(map[*haproxyDefaultsBlock]haproxyVersionOptions, len(defaultBlocks))
	for _, block := range defaultBlocks {
		observation, parseErr := parseHAProxyLines(block.lines, systemDefault, initialSection)
		if parseErr != nil {
			return nil, parseErr
		}
		defaultObservations[block] = observation
		defaultOptions[block] = haproxySectionVersionOptions(block.lines, ScopeGlobal)
	}
	contexts := make([]Observation, 0)
	for _, current := range sections {
		var prelude, binds []string
		for _, line := range current.lines {
			fields, _ := haproxyTokens(strings.TrimSpace(line))
			if len(fields) > 0 && CanonicalKeyword(fields[0], SoftwareHAProxy) == string(HAProxyKeywordBind) {
				binds = append(binds, line)
			} else {
				prelude = append(prelude, line)
			}
		}
		sectionLines := append([]string{current.header}, prelude...)
		preludeObs, parseErr := parseHAProxyLines(sectionLines, systemDefault, initialSection)
		if parseErr != nil {
			return nil, parseErr
		}
		base := Observation{Software: SoftwareHAProxy, Scope: ScopeBind, Complete: globalObs.Complete && preludeObs.Complete}
		overlayHAProxyObservation(&base, globalObs)
		if current.defaults != nil {
			defaultsObs := defaultObservations[current.defaults]
			base.Complete = base.Complete && defaultsObs.Complete
			overlayHAProxyObservation(&base, defaultsObs)
		}
		overlayHAProxyObservation(&base, preludeObs)
		base.CertPaths = base.CertPaths[:len(base.CertPaths):len(base.CertPaths)]
		base.CAPaths = base.CAPaths[:len(base.CAPaths):len(base.CAPaths)]
		base.DHParamPaths = base.DHParamPaths[:len(base.DHParamPaths):len(base.DHParamPaths)]
		base.Unresolved = base.Unresolved[:len(base.Unresolved):len(base.Unresolved)]
		base.Unparsed = base.Unparsed[:len(base.Unparsed):len(base.Unparsed)]
		versionOptions := globalOptions
		if current.defaults != nil {
			versionOptions = mergeHAProxyOptionStates(versionOptions, defaultOptions[current.defaults])
		}
		versionOptions = mergeHAProxyOptionStates(versionOptions, haproxySectionVersionOptions(sectionLines, ScopeServer))
		for _, bind := range binds {
			bindLines := []string{current.header, bind}
			bindObs, bindErr := parseHAProxyLines(bindLines, systemDefault, initialSection)
			if bindErr != nil {
				return nil, bindErr
			}
			context := base
			overlayHAProxyObservation(&context, bindObs)
			context.Scope = ScopeBind
			context.TLSContext = bindObs.TLSContext
			context.TLSStatusUnresolved = bindObs.TLSStatusUnresolved
			context.ServerContexts = 0
			options := versionOptions
			options.apply(haproxyBindOptions(bind), ScopeBind)
			if min, configured := options.minimumEnabled(); configured {
				context.VersionSrc, context.VersionScope = ValueExplicit, options.scope
				if min == "" || options.unresolved {
					context.Unresolved = appendUnique(context.Unresolved, DirectiveSSLMinVer)
				} else {
					context.MinVersion = min
				}
			}
			if len(bindObs.DHParamPaths) > 0 {
				context.DHParamPaths = append(context.DHParamPaths, bindObs.DHParamPaths...)
			}
			if len(bindObs.CertPaths) > 0 {
				context.CertPaths = append(context.CertPaths, bindObs.CertPaths...)
			}
			if len(bindObs.CAPaths) > 0 {
				context.CAPaths = append(context.CAPaths, bindObs.CAPaths...)
			}
			contexts = append(contexts, context)
		}
	}
	return contexts, nil
}

func parseHAProxyLines(lines []string, systemDefault, initialSection string) (Observation, error) {
	returnObservation, _, err := parseConfigFlatStatements([]byte(strings.Join(lines, "\n")), SoftwareHAProxy, systemDefault, initialSection, lines)
	return returnObservation, err
}

func haproxySectionVersionOptions(lines []string, scope Scope) haproxyVersionOptions {
	var options haproxyVersionOptions
	for _, line := range lines {
		fields, err := haproxyTokens(strings.TrimSpace(line))
		if err != nil || len(fields) < 2 {
			continue
		}
		directive, _ := ParseHAProxyDirective(CanonicalKeyword(fields[0], SoftwareHAProxy))
		if directive == HAProxySSLDefaultBindOptions {
			options.apply(fields[1:], scope)
		}
	}
	return options
}

func haproxyBindOptions(line string) []string {
	fields, err := haproxyTokens(strings.TrimSpace(line))
	if err != nil || len(fields) < 2 {
		return nil
	}
	return fields[1:]
}

func mergeHAProxyOptionStates(parent, own haproxyVersionOptions) haproxyVersionOptions {
	if own.configured || own.unresolved {
		if own.minimum != "" {
			parent.minimum = own.minimum
		}
		if own.maximum != "" {
			parent.maximum = own.maximum
		}
		for i, disabled := range own.disabled {
			parent.disabled[i] = parent.disabled[i] || disabled
		}
		parent.configured = parent.configured || own.configured
		parent.unresolved = parent.unresolved || own.unresolved
		if own.scope != "" {
			parent.scope = own.scope
		}
	}
	return parent
}

func overlayHAProxyObservation(destination *Observation, source Observation) {
	if source.GroupsSource != "" && (destination.GroupsSource == "" || ScopeCanOverride(destination.GroupsScope, source.GroupsScope)) {
		destination.Groups = source.Groups
		destination.GroupsScope, destination.GroupsSource = source.GroupsScope, source.GroupsSource
		destination.UnknownGroups = source.UnknownGroups
	}
	destination.Unresolved = appendUniqueMany(destination.Unresolved, source.Unresolved...)
	destination.Unparsed = appendUniqueMany(destination.Unparsed, source.Unparsed...)
	destination.Complete = destination.Complete && source.Complete
	destination.CertPaths = append(destination.CertPaths, source.CertPaths...)
	destination.CAPaths = append(destination.CAPaths, source.CAPaths...)
	destination.DHParamPaths = append(destination.DHParamPaths, source.DHParamPaths...)
	if source.CRTBase != "" {
		destination.CRTBase = source.CRTBase
	}
	if source.CABase != "" {
		destination.CABase = source.CABase
	}
}

func appendUniqueMany(destination []Directive, directives ...Directive) []Directive {
	for _, directive := range directives {
		destination = appendUnique(destination, directive)
	}
	return destination
}
