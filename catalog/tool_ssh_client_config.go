// SPDX-License-Identifier: Apache-2.0

package catalog

const ToolSSHClientConfig ToolID = "ssh-client-config"

const CheckSSHClientConfig CheckID = "sshconfig.config"

const (
	ReasonSSHClientConfigExplicitLists       Reason      = "sshconfig.config.explicit_lists"
	ReasonSSHClientConfigDefaultsAssumed     Reason      = "sshconfig.config.defaults_assumed"
	ReasonSSHClientConfigUnparsedDirective   Reason      = "sshconfig.config.unparsed_directive"
	ReasonSSHClientConfigValueUnresolved     Reason      = "sshconfig.config.value_unresolved"
	ReasonSSHClientConfigScopedBlocksIgnored Reason      = "sshconfig.config.scoped_blocks_ignored"
	EvidenceBlocksIgnored                    EvidenceKey = "blocksIgnored"
	EvidenceSettingsIgnored                  EvidenceKey = "settingsIgnored"
)

var sshClientConfigCheck = check(CheckSSHClientConfig, "OpenSSH client configuration evidence", []int{1, 2, 6},
	spec(ReasonSSHClientConfigExplicitLists, "KexAlgorithms or HostKeyAlgorithms is set in the global client configuration", Info, AnchorUnset, Info, AnchorUnset),
	spec(ReasonSSHClientConfigDefaultsAssumed, "Algorithm lists derived from the OpenSSH defaults for the detected version", Info, AnchorUnset, Info, AnchorUnset),
	spec(ReasonSSHClientConfigUnparsedDirective, "A configuration directive could not be interpreted", Info, AnchorUnset, Info, AnchorUnset),
	spec(ReasonSSHClientConfigValueUnresolved, "A grade-relevant value is not plain text and its grade is withheld", Info, AnchorUnset, Info, AnchorUnset),
	spec(ReasonSSHClientConfigScopedBlocksIgnored, "Host or Match blocks that apply to some connections only were not graded", Info, AnchorUnset, Info, AnchorUnset),
)

func init() {
	ToolIDs = append(ToolIDs, ToolSSHClientConfig)
	CheckIDs = append(CheckIDs, CheckSSHClientConfig)
	ReasonCodes = append(ReasonCodes, ReasonSSHClientConfigExplicitLists, ReasonSSHClientConfigDefaultsAssumed, ReasonSSHClientConfigUnparsedDirective, ReasonSSHClientConfigValueUnresolved, ReasonSSHClientConfigScopedBlocksIgnored)
	EvidenceKeys = append(EvidenceKeys, EvidenceBlocksIgnored, EvidenceSettingsIgnored)
	Register(Tool{ID: ToolSSHClientConfig, Name: "OpenSSH client configuration", Kind: KindLocal,
		Checks: []Check{sshClientConfigCheck, sshKex.With(), sshHost.With()},
		Detection: Detection{
			Scheme:      AuditScheme(ToolSSHClientConfig),
			ConfigFiles: []string{"/etc/ssh/ssh_config", "/etc/ssh/ssh_config.d/*.conf"},
			// systemd 256 and later ships a client drop-in that distributions
			// link into /etc/ssh/ssh_config.d, and Fedora and RHEL include the
			// crypto-policies back-end (a link into /usr/share/crypto-policies)
			// from 50-redhat.conf.
			Roots: []string{
				"/etc/ssh", "/usr/lib/systemd/ssh_config.d",
				"/etc/crypto-policies/back-ends", "/usr/share/crypto-policies",
			},
			Packages: []string{"openssh-client", "openssh-clients", "openssh"},
			Binaries: []string{string(ToolSSH)},
		}})
}
