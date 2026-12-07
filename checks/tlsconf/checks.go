// SPDX-License-Identifier: Apache-2.0

// Package tlsconf grades shared observations from TLS configuration parsers.
package tlsconf

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func Config(observation tlsconf.Observation) []catalog.Finding {
	var findings []catalog.Finding
	add := func(check catalog.CheckID, reason catalog.Reason, observed map[string]any) {
		findings = append(findings, catalog.Finding{Check: check, Reason: reason, Observed: observed})
	}
	base := map[string]any{string(catalog.EvidenceSoftware): string(observation.Software), string(catalog.EvidenceScope): string(observation.Scope)}
	if observation.ServerContexts > 0 {
		base[string(catalog.EvidenceContextsGraded)] = observation.ServerContexts
	}
	if observation.CertificatesOutsideRoots > 0 {
		base[string(catalog.EvidenceOutsideRootCerts)] = observation.CertificatesOutsideRoots
	}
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
		}
		observed := clone(protocolBase)
		observed[string(catalog.EvidenceConfigured)] = true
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

func directiveEvidence(observation tlsconf.Observation, directives []tlsconf.Directive) map[string]any {
	observed := map[string]any{
		string(catalog.EvidenceDirectives): directiveNames(directives),
		string(catalog.EvidenceDimensions): affectedDimensions(directives),
	}
	if observation.ServerContexts > 0 {
		observed[string(catalog.EvidenceContextsGraded)] = observation.ServerContexts
	}
	if observation.CertificatesOutsideRoots > 0 {
		observed[string(catalog.EvidenceOutsideRootCerts)] = observation.CertificatesOutsideRoots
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
		if v == catalog.GroupX25519 || v == catalog.GroupP256 || v == catalog.GroupX448 || v == catalog.GroupFFDHE2048 || v == catalog.GroupFFDHE3072 || v == catalog.GroupFFDHE4096 || v == catalog.GroupFFDHE6144 || v == catalog.GroupFFDHE8192 || v == catalog.GroupP521 || v == catalog.GroupBrainpoolP256TLS13 || v == catalog.GroupBrainpoolP384TLS13 || v == catalog.GroupBrainpoolP512TLS13 || v == catalog.GroupCurveSM2 {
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
		case tlsconf.DirectiveGroups, tlsconf.DirectiveCurves, tlsconf.DirectiveSSLECDHCurve, tlsconf.DirectiveBindCurves, tlsconf.DirectiveHAProxyBindCurves:
			add(tlsconf.DimensionGroups)
		case tlsconf.DirectiveSSLProtocols, tlsconf.DirectiveSSLProtocol, tlsconf.DirectiveMinProtocol, tlsconf.DirectiveSSLMinVer:
			add(tlsconf.DimensionProtocols)
		case tlsconf.DirectiveDHParameters, tlsconf.DirectiveSSLDHParam:
			add(tlsconf.DimensionDHParam)
		case tlsconf.DirectiveUnknown, tlsconf.DirectiveInclude, tlsconf.DirectiveOpenSSLConf, tlsconf.DirectiveSSLConf, tlsconf.DirectiveSystemDefault, tlsconf.DirectiveSSLConfCommand, tlsconf.DirectiveSSLOpenSSLConfCmd:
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
