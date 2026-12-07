// SPDX-License-Identifier: Apache-2.0

package catalog

var sshdConfigCheck = check(CheckSSHDConfig, "OpenSSH server configuration evidence", []int{1, 2, 6},
	spec(ReasonSSHDConfigExplicitLists, "KexAlgorithms or HostKeyAlgorithms is set in the configuration files", Info, AnchorUnset, Info, AnchorUnset),
	spec(ReasonSSHDConfigDefaultsAssumed, "Algorithm lists derived from the OpenSSH defaults for the detected version", Info, AnchorUnset, Info, AnchorUnset),
	spec(ReasonSSHDConfigEffectiveFromSSHDT, "Effective algorithm lists read from sshd -T", Info, AnchorUnset, Info, AnchorUnset),
	spec(ReasonSSHDConfigUnparsedDirective, "A configuration directive could not be interpreted", Info, AnchorUnset, Info, AnchorUnset),
)

func init() {
	Register(Tool{ID: ToolSSHDConfig, Name: "OpenSSH server configuration", Kind: KindLocal,
		Checks: []Check{sshdConfigCheck, sshKex.With(), sshHost.With()},
		Detection: Detection{
			Scheme:      AuditScheme(ToolSSHDConfig),
			STARTTLS:    UpgradeNone,
			ConfigFiles: []string{"/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/*.conf", "/etc/ssh/ssh_host_*_key.pub"},
			// systemd 256 and later ships a drop-in that distributions link
			// into /etc/ssh/sshd_config.d, and Fedora and RHEL include the
			// crypto-policies back-end (a link into
			// /usr/share/crypto-policies) from 50-redhat.conf.
			Roots: []string{
				"/etc/ssh", "/usr/lib/systemd/sshd_config.d",
				"/etc/crypto-policies/back-ends", "/usr/share/crypto-policies",
			},
			Packages: []string{"openssh-server", "openssh"},
			Binaries: []string{"sshd"},
		}})
}
