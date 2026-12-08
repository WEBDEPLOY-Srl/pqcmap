// SPDX-License-Identifier: Apache-2.0

package report

import "github.com/WEBDEPLOY-Srl/pqcmap/catalog"

// The text renderer shows these observed fields for the OpenSSH client
// configuration evidence rows; the layout mirrors the sshd.config rows.
func init() {
	for reason, keys := range map[catalog.Reason][]catalog.EvidenceKey{
		catalog.ReasonSSHClientConfigExplicitLists:       {catalog.EvidenceDirectives},
		catalog.ReasonSSHClientConfigDefaultsAssumed:     {catalog.EvidenceListsFromDefaults, catalog.EvidenceDefaultsVersion, catalog.EvidenceDetectedVersion},
		catalog.ReasonSSHClientConfigUnparsedDirective:   {catalog.EvidenceDirective, catalog.EvidenceConfigFile, catalog.EvidenceConfigLine, catalog.EvidenceProblem},
		catalog.ReasonSSHClientConfigValueUnresolved:     {catalog.EvidenceDirective, catalog.EvidenceConfigFile, catalog.EvidenceConfigLine, catalog.EvidenceProblem},
		catalog.ReasonSSHClientConfigScopedBlocksIgnored: {catalog.EvidenceBlocksIgnored, catalog.EvidenceSettingsIgnored},
	} {
		evidenceKeysByReason[reason] = keys
	}
}
