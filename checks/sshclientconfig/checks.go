// SPDX-License-Identifier: Apache-2.0

// Package sshclientconfig grades the evidence quality of an ssh client
// configuration audit. The algorithm findings themselves come from the
// ssh.kex and ssh.hostkeys checks, run on the derived proposal lists.
package sshclientconfig

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/sshclientconfig"
)

func finding(reason catalog.Reason, observed map[string]any) catalog.Finding {
	return catalog.Finding{Check: catalog.CheckSSHClientConfig, Reason: reason, Observed: observed}
}

func names(ds []sshclientconfig.Directive) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.Name())
	}
	return out
}

func located(reason catalog.Reason, u sshclientconfig.Unparsed) catalog.Finding {
	return finding(reason, map[string]any{
		string(catalog.EvidenceDirective):  u.Directive.Name(),
		string(catalog.EvidenceConfigFile): u.File,
		string(catalog.EvidenceConfigLine): u.Line,
		string(catalog.EvidenceProblem):    string(u.Problem),
	})
}

// Config returns the sshconfig.config findings for one audit.
func Config(obs sshclientconfig.Observation) []catalog.Finding {
	var out []catalog.Finding
	if len(obs.ExplicitDirectives) > 0 {
		out = append(out, finding(catalog.ReasonSSHClientConfigExplicitLists, map[string]any{
			string(catalog.EvidenceDirectives): names(obs.ExplicitDirectives),
		}))
	}
	if len(obs.ListsFromDefaults) > 0 {
		observed := map[string]any{
			string(catalog.EvidenceListsFromDefaults): names(obs.ListsFromDefaults),
			string(catalog.EvidenceDefaultsVersion):   obs.DefaultsVersion.String(),
			string(catalog.EvidenceVersionDetected):   obs.VersionDetected,
		}
		if obs.VersionDetected {
			observed[string(catalog.EvidenceDetectedVersion)] = obs.DetectedVersion.String()
		}
		out = append(out, finding(catalog.ReasonSSHClientConfigDefaultsAssumed, observed))
	}
	if obs.BlocksIgnored > 0 {
		out = append(out, finding(catalog.ReasonSSHClientConfigScopedBlocksIgnored, map[string]any{
			string(catalog.EvidenceBlocksIgnored):   obs.BlocksIgnored,
			string(catalog.EvidenceSettingsIgnored): obs.SettingsIgnored,
		}))
	}
	for _, u := range obs.Unresolved {
		out = append(out, located(catalog.ReasonSSHClientConfigValueUnresolved, u))
	}
	for _, u := range obs.Unparsed {
		out = append(out, located(catalog.ReasonSSHClientConfigUnparsedDirective, u))
	}
	return out
}
