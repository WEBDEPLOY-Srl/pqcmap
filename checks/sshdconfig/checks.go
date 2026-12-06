// SPDX-License-Identifier: Apache-2.0

// Package sshdconfig grades the evidence quality of an sshd configuration
// audit. The algorithm findings themselves come from the ssh.kex and
// ssh.hostkeys checks, run on the derived offered lists.
package sshdconfig

import (
	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/sshdconfig"
)

func finding(reason catalog.Reason, observed map[string]any) catalog.Finding {
	return catalog.Finding{Check: catalog.CheckSSHDConfig, Reason: reason, Observed: observed}
}

func names(ds []sshdconfig.Directive) []string {
	out := make([]string, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.Name())
	}
	return out
}

// Config returns the sshd.config findings for one audit.
func Config(obs sshdconfig.Observation) []catalog.Finding {
	var out []catalog.Finding
	if obs.FromSSHDT {
		out = append(out, finding(catalog.ReasonSSHDConfigEffectiveFromSSHDT, map[string]any{
			string(catalog.EvidenceHostKeyTypes): obs.HostKeyTypes,
		}))
		return out
	}
	if len(obs.ExplicitDirectives) > 0 {
		out = append(out, finding(catalog.ReasonSSHDConfigExplicitLists, map[string]any{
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
		out = append(out, finding(catalog.ReasonSSHDConfigDefaultsAssumed, observed))
	}
	for _, u := range obs.Unparsed {
		out = append(out, finding(catalog.ReasonSSHDConfigUnparsedDirective, map[string]any{
			string(catalog.EvidenceDirective):  u.Directive.Name(),
			string(catalog.EvidenceConfigFile): u.File,
			string(catalog.EvidenceConfigLine): u.Line,
			string(catalog.EvidenceProblem):    string(u.Problem),
		}))
	}
	return out
}
