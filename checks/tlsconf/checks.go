// SPDX-License-Identifier: Apache-2.0

// Package tlsconf grades shared observations from TLS configuration parsers.
package tlsconf

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func Config(observation tlsconf.Observation) []catalog.Finding {
	if observation.NoTLSContexts {
		return nil
	}
	if len(observation.Contexts) == 0 {
		return configOne(observation)
	}
	if !observation.Complete {
		observation.Contexts = nil
		return configOne(observation)
	}
	return gradeContexts(observation)
}

func configOne(observation tlsconf.Observation) []catalog.Finding {
	var findings []catalog.Finding
	add := func(check catalog.CheckID, reason catalog.Reason, observed map[string]any) {
		findings = append(findings, catalog.Finding{Check: check, Reason: reason, Observed: observed})
	}
	base := map[string]any{string(catalog.EvidenceSoftware): string(observation.Software), string(catalog.EvidenceScope): string(observation.Scope)}
	graded := observation.ServerContexts
	if graded == 0 {
		graded = 1
	}
	base[string(catalog.EvidenceContextsGraded)] = graded
	base[string(catalog.EvidenceContextsWithheld)] = 0
	base[string(catalog.EvidenceContextsSkippedNonTLS)] = observation.ContextsSkippedNonTLS
	base[string(catalog.EvidenceOutsideRootCerts)] = observation.CertificatesOutsideRoots
	groupsBase := clone(base)
	if observation.GroupsScope != "" {
		groupsBase[string(catalog.EvidenceScope)] = string(observation.GroupsScope)
	}
	protocolBase := clone(base)
	if observation.VersionScope != "" {
		protocolBase[string(catalog.EvidenceScope)] = string(observation.VersionScope)
	}
	dhBase := clone(base)
	if observation.DHParamScope != "" {
		dhBase[string(catalog.EvidenceScope)] = string(observation.DHParamScope)
	}
	if len(observation.Unparsed) > 0 {
		add(catalog.CheckTLSConfGroups, catalog.ReasonTLSConfDirectiveUnparsed, directiveEvidence(observation, observation.Unparsed))
	}
	if len(observation.Unresolved) > 0 {
		add(catalog.CheckTLSConfGroups, catalog.ReasonTLSConfValueUnresolved, directiveEvidence(observation, observation.Unresolved))
	}
	if !observation.Complete {
		return findings
	}
	if observation.GroupsSource != "" {
		switch observation.GroupsSource {
		case tlsconf.ValueDefault, tlsconf.ValueSystemDefault:
			observed := clone(groupsBase)
			observed[string(catalog.EvidenceSource)] = string(observation.GroupsSource)
			observed[string(catalog.EvidenceDefaultBasis)] = string(observation.DefaultBasis)
			add(catalog.CheckTLSConfGroups, catalog.ReasonTLSConfGroupsDefaultAssumed, observed)
		default:
			if !hasAffectedDimension(observation.Unresolved, observation.Unparsed, tlsconf.DimensionGroups) {
				if observation.UnknownGroups {
					add(catalog.CheckTLSConfGroups, catalog.ReasonTLSConfGroupsUnknownName, clone(groupsBase))
					break
				}
				observed := clone(groupsBase)
				observed[string(catalog.EvidenceGroupCount)] = len(observation.Groups)
				if hasHybrid(observation.Groups) && hasWeak(observation.Groups) {
					add(catalog.CheckTLSConfGroups, catalog.ReasonTLSConfGroupsHybridWithWeak, observed)
				} else if hasHybridCNSA(observation.Groups) {
					add(catalog.CheckTLSConfGroups, catalog.ReasonTLSConfGroupsHybridCNSAListed, observed)
				} else if hasHybrid(observation.Groups) {
					add(catalog.CheckTLSConfGroups, catalog.ReasonTLSConfGroupsHybridP384Only, observed)
				} else {
					add(catalog.CheckTLSConfGroups, catalog.ReasonTLSConfGroupsNoHybridListed, observed)
				}
			}
		}
	}
	if observation.MinVersion != "" && observation.VersionSrc == tlsconf.ValueExplicit && !hasAffectedDimension(observation.Unresolved, observation.Unparsed, tlsconf.DimensionProtocols) {
		reason := catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed
		switch observation.MinVersion {
		case catalog.VersionTLS13:
			reason = catalog.ReasonTLSConfProtocolsTLS13Only
		case catalog.VersionTLS12:
			reason = catalog.ReasonTLSConfProtocolsTLS12Allowed
			if observation.Software == tlsconf.SoftwarePostfix && observation.VersionScope == tlsconf.ScopeServer {
				// Only the opportunistic smtpd list is informational: the
				// mandatory and client lists are graded as everywhere else.
				reason = catalog.ReasonTLSConfProtocolsTLS12Opportunistic
			}
		}
		observed := clone(protocolBase)
		observed[string(catalog.EvidenceConfigured)] = true
		if observation.ApacheProtocolRelative {
			observed[string(catalog.EvidenceDefaultBasis)] = string(observation.DefaultBasis)
		}
		add(catalog.CheckTLSConfProtocols, reason, observed)
	}
	if observation.VersionSrc == tlsconf.ValueDefault || observation.VersionSrc == tlsconf.ValueSystemDefault {
		observed := clone(protocolBase)
		observed[string(catalog.EvidenceSource)] = string(observation.VersionSrc)
		observed[string(catalog.EvidenceDefaultBasis)] = string(observation.DefaultBasis)
		add(catalog.CheckTLSConfProtocols, catalog.ReasonTLSConfProtocolsDefaultAssumed, observed)
	}
	if observation.DHParamBits > 0 && !hasAffectedDimension(observation.Unresolved, observation.Unparsed, tlsconf.DimensionDHParam) {
		reason := catalog.ReasonTLSConfDHParamBelow3072
		if observation.DHParamBits >= 3072 {
			reason = catalog.ReasonTLSConfDHParam3072OrMore
		}
		observed := clone(dhBase)
		observed[string(catalog.EvidenceBits)] = observation.DHParamBits
		add(catalog.CheckTLSConfDHParam, reason, observed)
	}
	return findings
}

type contextCandidate struct {
	finding  catalog.Finding
	severity int
	order    int
}

func gradeContexts(observation tlsconf.Observation) []catalog.Finding {
	type dimensionState struct {
		candidates    []contextCandidate
		graded        int
		withheld      int
		unresolved    []tlsconf.Directive
		unparsed      []tlsconf.Directive
		dimensions    []tlsconf.Dimension
		gradedIDs     map[int]bool
		unresolvedIDs map[int]bool
		unparsedIDs   map[int]bool
	}
	states := map[tlsconf.Dimension]*dimensionState{
		tlsconf.DimensionGroups:    {},
		tlsconf.DimensionProtocols: {},
		tlsconf.DimensionDHParam:   {},
	}
	var auxUnresolved []tlsconf.Directive
	auxContexts := map[int]bool{}
	tool := tlsConfTool(observation.Software)
	profile := observation.Profile
	if profile == "" {
		profile = catalog.Pragmatic
	}
	for contextIndex, context := range observation.Contexts {
		context.Contexts = nil
		context.Profile = profile
		if !tlsconf.IsServingContext(context) || !context.TLSContext {
			continue
		}
		if !context.Complete {
			continue
		}
		findings := configOne(context)
		if len(context.UnresolvedNonGrading) > 0 {
			auxUnresolved = appendUniqueDirectives(auxUnresolved, context.UnresolvedNonGrading...)
			auxContexts[contextIndex] = true
		}
		blocked := map[tlsconf.Dimension]bool{}
		for _, dimension := range []tlsconf.Dimension{tlsconf.DimensionGroups, tlsconf.DimensionProtocols, tlsconf.DimensionDHParam} {
			if context.TLSStatusUnresolved || hasAffectedDimension(context.Unresolved, context.Unparsed, dimension) {
				blocked[dimension] = true
				state := states[dimension]
				state.withheld++
				state.dimensions = appendDimension(state.dimensions, dimension)
				for _, directive := range context.Unresolved {
					if includesDimension(affectedDimensions([]tlsconf.Directive{directive}), dimension) {
						state.unresolved = appendUniqueDirective(state.unresolved, directive)
						if state.unresolvedIDs == nil {
							state.unresolvedIDs = map[int]bool{}
						}
						state.unresolvedIDs[contextIndex] = true
					}
				}
				for _, directive := range context.Unparsed {
					if includesDimension(affectedDimensions([]tlsconf.Directive{directive}), dimension) {
						state.unparsed = appendUniqueDirective(state.unparsed, directive)
						if state.unparsedIDs == nil {
							state.unparsedIDs = map[int]bool{}
						}
						state.unparsedIDs[contextIndex] = true
					}
				}
			}
		}
		for _, finding := range findings {
			dimension, ok := gradeDimension(finding)
			if !ok || blocked[dimension] {
				continue
			}
			state := states[dimension]
			state.dimensions = appendDimension(state.dimensions, dimension)
			state.graded++
			if state.gradedIDs == nil {
				state.gradedIDs = map[int]bool{}
			}
			state.gradedIDs[contextIndex] = true
			state.candidates = append(state.candidates, contextCandidate{
				finding:  finding,
				severity: outcomeSeverity(tool, finding.Reason, profile),
				order:    reasonOrder(tool, finding.Check, finding.Reason),
			})
		}
	}

	var output []catalog.Finding
	for _, dimension := range []tlsconf.Dimension{tlsconf.DimensionGroups, tlsconf.DimensionProtocols, tlsconf.DimensionDHParam} {
		state := states[dimension]
		var worst *contextCandidate
		for i := range state.candidates {
			candidate := &state.candidates[i]
			if worst == nil || candidate.severity > worst.severity || candidate.severity == worst.severity && candidate.order < worst.order {
				worst = candidate
			}
		}
		if worst != nil && (state.withheld == 0 || worst.severity != outcomeSeverityValue(catalog.Pass)) {
			observed := clone(worst.finding.Observed)
			observed[string(catalog.EvidenceContextsGraded)] = state.graded
			observed[string(catalog.EvidenceContextsWithheld)] = state.withheld
			observed[string(catalog.EvidenceContextsSkippedNonTLS)] = observation.ContextsSkippedNonTLS
			observed[string(catalog.EvidenceOutsideRootCerts)] = observation.CertificatesOutsideRoots
			worst.finding.Observed = observed
			output = append(output, worst.finding)
		}
	}
	var unresolved, unparsed []tlsconf.Directive
	var unresolvedDimensions, unparsedDimensions []tlsconf.Dimension
	unresolvedGraded, unresolvedWithheld := map[int]bool{}, map[int]bool{}
	unparsedGraded, unparsedWithheld := map[int]bool{}, map[int]bool{}
	for _, dimension := range []tlsconf.Dimension{tlsconf.DimensionGroups, tlsconf.DimensionProtocols, tlsconf.DimensionDHParam} {
		state := states[dimension]
		unresolved = appendUniqueDirectives(unresolved, state.unresolved...)
		unparsed = appendUniqueDirectives(unparsed, state.unparsed...)
		if len(state.unresolved) > 0 {
			unresolvedDimensions = appendDimension(unresolvedDimensions, dimension)
			mergeContextIDs(unresolvedGraded, state.gradedIDs)
			mergeContextIDs(unresolvedWithheld, state.unresolvedIDs)
		}
		if len(state.unparsed) > 0 {
			unparsedDimensions = appendDimension(unparsedDimensions, dimension)
			mergeContextIDs(unparsedGraded, state.gradedIDs)
			mergeContextIDs(unparsedWithheld, state.unparsedIDs)
		}
	}
	if len(auxUnresolved) > 0 {
		unresolved = appendUniqueDirectives(unresolved, auxUnresolved...)
		mergeContextIDs(unresolvedGraded, auxContexts)
	}
	if len(unresolved) > 0 {
		output = append(output, catalog.Finding{Check: catalog.CheckTLSConfGroups, Reason: catalog.ReasonTLSConfValueUnresolved, Observed: contextEvidence(unresolved, nil, unresolvedDimensions, len(unresolvedGraded), len(unresolvedWithheld), observation.CertificatesOutsideRoots, observation.ContextsSkippedNonTLS)})
	}
	if len(unparsed) > 0 {
		output = append(output, catalog.Finding{Check: catalog.CheckTLSConfGroups, Reason: catalog.ReasonTLSConfDirectiveUnparsed, Observed: contextEvidence(nil, unparsed, unparsedDimensions, len(unparsedGraded), len(unparsedWithheld), observation.CertificatesOutsideRoots, observation.ContextsSkippedNonTLS)})
	}
	return output
}

func mergeContextIDs(dst, src map[int]bool) {
	for id := range src {
		dst[id] = true
	}
}

func gradeDimension(finding catalog.Finding) (tlsconf.Dimension, bool) {
	switch finding.Check {
	case catalog.CheckTLSConfGroups:
		if finding.Reason == catalog.ReasonTLSConfDirectiveUnparsed || finding.Reason == catalog.ReasonTLSConfValueUnresolved {
			return "", false
		}
		return tlsconf.DimensionGroups, true
	case catalog.CheckTLSConfProtocols:
		return tlsconf.DimensionProtocols, true
	case catalog.CheckTLSConfDHParam:
		return tlsconf.DimensionDHParam, true
	default:
		return "", false
	}
}

func tlsConfTool(software tlsconf.Software) catalog.ToolID {
	switch software {
	case tlsconf.SoftwareNginx:
		return catalog.ToolNginxConfig
	case tlsconf.SoftwareApache:
		return catalog.ToolApacheConfig
	case tlsconf.SoftwareHAProxy:
		return catalog.ToolHAProxyConfig
	case tlsconf.SoftwareOpenSSL:
		return catalog.ToolOpenSSLCNF
	case tlsconf.SoftwarePostfix:
		return catalog.ToolPostfixConfig
	case tlsconf.SoftwareOpenVPN:
		return catalog.ToolOpenVPNConfig
	case tlsconf.SoftwareDovecot:
		return catalog.ToolDovecotConfig
	default:
		return ""
	}
}

func outcomeSeverity(tool catalog.ToolID, reason catalog.Reason, profile catalog.Profile) int {
	if reason == catalog.ReasonTLSConfProtocolsDefaultAssumed {
		return 25
	}
	if reason == catalog.ReasonTLSConfProtocolsTLS12Opportunistic {
		return 25
	}
	spec, ok := catalog.ReasonFor(tool, reason)
	if !ok {
		return 0
	}
	return outcomeSeverityValue(spec.Outcomes[profile])
}

func outcomeSeverityValue(outcome catalog.Outcome) int {
	switch outcome {
	case catalog.Error:
		return 50
	case catalog.Fail:
		return 40
	case catalog.Warn:
		return 30
	case catalog.Pass:
		return 20
	case catalog.Info:
		return 10
	default:
		return 0
	}
}

func appendDimension(values []tlsconf.Dimension, value tlsconf.Dimension) []tlsconf.Dimension {
	if !includesDimension(values, value) {
		return append(values, value)
	}
	return values
}

func reasonOrder(tool catalog.ToolID, check catalog.CheckID, reason catalog.Reason) int {
	for _, registered := range catalog.Default.Tools {
		if registered.ID != tool {
			continue
		}
		for _, row := range registered.Checks {
			if row.ID != check {
				continue
			}
			for i, candidate := range row.Reasons {
				if candidate.Code == reason {
					return i
				}
			}
		}
	}
	return int(^uint(0) >> 1)
}

func contextEvidence(unresolved, unparsed []tlsconf.Directive, dimensions []tlsconf.Dimension, graded, withheld, outsideRoots, skipped int) map[string]any {
	if dimensions == nil {
		dimensions = []tlsconf.Dimension{}
	}
	directives := appendUniqueDirectives(unresolved, unparsed...)
	return map[string]any{
		string(catalog.EvidenceDirectives):            directiveNames(directives),
		string(catalog.EvidenceDimensions):            dimensions,
		string(catalog.EvidenceContextsGraded):        graded,
		string(catalog.EvidenceContextsWithheld):      withheld,
		string(catalog.EvidenceContextsSkippedNonTLS): skipped,
		string(catalog.EvidenceOutsideRootCerts):      outsideRoots,
	}
}

func appendUniqueDirective(values []tlsconf.Directive, value tlsconf.Directive) []tlsconf.Directive {
	for _, old := range values {
		if old == value {
			return values
		}
	}
	return append(values, value)
}

func appendUniqueDirectives(first []tlsconf.Directive, second ...tlsconf.Directive) []tlsconf.Directive {
	for _, value := range second {
		first = appendUniqueDirective(first, value)
	}
	return first
}

func includesDimension(values []tlsconf.Dimension, want tlsconf.Dimension) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}

func directiveEvidence(observation tlsconf.Observation, directives []tlsconf.Directive) map[string]any {
	observed := map[string]any{
		string(catalog.EvidenceDirectives):            directiveNames(directives),
		string(catalog.EvidenceDimensions):            affectedDimensions(directives),
		string(catalog.EvidenceContextsGraded):        observation.ServerContexts,
		string(catalog.EvidenceContextsWithheld):      0,
		string(catalog.EvidenceContextsSkippedNonTLS): observation.ContextsSkippedNonTLS,
		string(catalog.EvidenceOutsideRootCerts):      observation.CertificatesOutsideRoots,
	}
	return observed
}

func Groups(observation tlsconf.Observation) []catalog.Finding {
	return only(Config(observation), catalog.CheckTLSConfGroups)
}
func Protocols(observation tlsconf.Observation) []catalog.Finding {
	return only(Config(observation), catalog.CheckTLSConfProtocols)
}
func DHParam(observation tlsconf.Observation) []catalog.Finding {
	return only(Config(observation), catalog.CheckTLSConfDHParam)
}
func only(findings []catalog.Finding, check catalog.CheckID) []catalog.Finding {
	var out []catalog.Finding
	for _, finding := range findings {
		if finding.Check == check {
			out = append(out, finding)
		}
	}
	return out
}

func clone(in map[string]any) map[string]any {
	out := make(map[string]any, len(in)+2)
	for k, v := range in {
		out[k] = v
	}
	return out
}
func contains(values []tlsconf.Directive, want tlsconf.Directive) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
func directiveNames(values []tlsconf.Directive) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		out = append(out, string(value))
	}
	return out
}
func hasHybrid(values []catalog.Group) bool {
	for _, v := range values {
		if isHybrid(v) || v == catalog.GroupMLKEM512 || v == catalog.GroupMLKEM768 || v == catalog.GroupMLKEM1024 {
			return true
		}
	}
	return false
}
func hasHybridCNSA(values []catalog.Group) bool {
	for _, v := range values {
		if v == catalog.GroupSecP384r1MLKEM1024 || v == catalog.GroupMLKEM1024 {
			return true
		}
	}
	return false
}
func hasWeak(values []catalog.Group) bool {
	for _, v := range values {
		if v == catalog.GroupX25519 || v == catalog.GroupP256 || v == catalog.GroupX448 || v == catalog.GroupFFDHE2048 || v == catalog.GroupBrainpoolP256TLS13 || v == catalog.GroupBrainpoolP384TLS13 || v == catalog.GroupBrainpoolP512TLS13 || v == catalog.GroupCurveSM2 {
			return true
		}
	}
	return false
}

func hasAffectedDimension(unresolved, unparsed []tlsconf.Directive, dimension tlsconf.Dimension) bool {
	return containsDimension(affectedDimensions(append(unresolved, unparsed...)), dimension)
}

func containsDimension(values []tlsconf.Dimension, dimension tlsconf.Dimension) bool {
	for _, value := range values {
		if value == dimension {
			return true
		}
	}
	return false
}

func affectedDimensions(directives []tlsconf.Directive) []tlsconf.Dimension {
	var out []tlsconf.Dimension
	add := func(value tlsconf.Dimension) {
		if !containsDimension(out, value) {
			out = append(out, value)
		}
	}
	for _, directive := range directives {
		switch directive {
		case tlsconf.DirectiveOpenVPNTLSGroups, tlsconf.DirectiveOpenVPNECDHCurve:
			add(tlsconf.DimensionGroups)
		case tlsconf.DirectiveOpenVPNTLSVersionMin:
			add(tlsconf.DimensionProtocols)
		case tlsconf.DirectiveOpenVPNDH:
			add(tlsconf.DimensionDHParam)
		case tlsconf.DirectiveOpenVPNTLSServer, tlsconf.DirectiveOpenVPNTLSClient, tlsconf.DirectiveOpenVPNServer, tlsconf.DirectiveOpenVPNClient:
			add(tlsconf.DimensionGroups)
			add(tlsconf.DimensionProtocols)
			add(tlsconf.DimensionDHParam)
		case tlsconf.DirectiveGroups, tlsconf.DirectiveCurves, tlsconf.DirectiveSSLECDHCurve, tlsconf.DirectiveBindCurves, tlsconf.DirectiveHAProxyBindCurves, tlsconf.DirectiveECDHParameters, tlsconf.DirectiveDovecotSSLCurveList:
			add(tlsconf.DimensionGroups)
		case tlsconf.DirectiveSSLProtocols, tlsconf.DirectiveSSLProtocol, tlsconf.DirectiveMinProtocol, tlsconf.DirectiveProtocol, tlsconf.DirectiveSSLMinVer, tlsconf.DirectiveHAProxyBindOptions, tlsconf.DirectiveDovecotSSLMinProtocol:
			add(tlsconf.DimensionProtocols)
		case tlsconf.DirectiveDHParameters, tlsconf.DirectiveSSLDHParam, tlsconf.DirectiveSSLDHParamFile, tlsconf.DirectiveDovecotSSLDH, tlsconf.DirectiveDovecotSSLServerDHFile:
			add(tlsconf.DimensionDHParam)
		case tlsconf.DirectivePostfixSMTPDTLSProtocols, tlsconf.DirectivePostfixSMTPDMandatoryTLSProtocols, tlsconf.DirectivePostfixSMTPClientTLSProtocols, tlsconf.DirectivePostfixSMTPClientMandatoryTLS:
			add(tlsconf.DimensionProtocols)
		case tlsconf.DirectivePostfixTLSEECDHAutoCurves, tlsconf.DirectivePostfixTLSFFDHEAutoGroups, tlsconf.DirectivePostfixSMTPDTLSEECDHGrade:
			add(tlsconf.DimensionGroups)
		case tlsconf.DirectivePostfixSMTPDTLSDH1024ParamFile:
			add(tlsconf.DimensionDHParam)
		case tlsconf.DirectiveSSLConfCommand:
			add(tlsconf.DimensionGroups)
			add(tlsconf.DimensionProtocols)
		case tlsconf.DirectiveHAProxyBind:
			add(tlsconf.DimensionGroups)
			add(tlsconf.DimensionProtocols)
		case tlsconf.DirectiveUnknown, tlsconf.DirectiveInclude, tlsconf.DirectiveOpenSSLConf, tlsconf.DirectiveSSLConf, tlsconf.DirectiveSystemDefault, tlsconf.DirectiveSSLOpenSSLConfCmd, tlsconf.DirectiveSSLEngine, tlsconf.DirectivePostfixSMTPDSecurityLevel, tlsconf.DirectivePostfixSMTPClientSecurityLevel, tlsconf.DirectivePostfixSMTPDWrapperMode, tlsconf.DirectivePostfixSMTPDUseTLS, tlsconf.DirectivePostfixSMTPDEnforceTLS, tlsconf.DirectivePostfixSMTPUseTLS, tlsconf.DirectivePostfixSMTPEnforceTLS, tlsconf.DirectiveDovecotSSL, tlsconf.DirectiveDovecotInclude, tlsconf.DirectiveDovecotIncludeTry:
			add(tlsconf.DimensionGroups)
			add(tlsconf.DimensionProtocols)
			add(tlsconf.DimensionDHParam)
		}
	}
	return out
}

func isHybrid(value catalog.Group) bool {
	switch value {
	case catalog.GroupX25519MLKEM768, catalog.GroupSecP256r1MLKEM768, catalog.GroupSecP256r1MLKEM512, catalog.GroupSecP384r1MLKEM1024, catalog.GroupX448MLKEM1024, catalog.GroupMLKEM512X25519, catalog.GroupCurveSM2MLKEM768:
		return true
	default:
		return false
	}
}
