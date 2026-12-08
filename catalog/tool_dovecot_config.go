// SPDX-License-Identifier: Apache-2.0

package catalog

const ToolDovecotConfig ToolID = "dovecot-config"
const (
	PackageDovecot     packageName = "dovecot"
	PackageDovecotCore packageName = "dovecot-core"
)

func init() {
	ToolIDs = append(ToolIDs, ToolDovecotConfig)
	Register(Tool{
		ID: ToolDovecotConfig, Name: "Dovecot TLS configuration", Kind: KindLocal,
		Checks: tlsConfChecks(),
		Detection: Detection{
			Scheme:      AuditScheme(ToolDovecotConfig),
			ConfigFiles: []string{ConfigRootDovecot() + "/dovecot.conf", ConfigRootDovecot() + "/conf.d/*.conf"},
			// /usr/share/dovecot holds the Debian DH parameters and protocols.d includes.
			Roots:    []string{ConfigRootDovecot(), ConfigRootDovecotShare()},
			Packages: []string{string(PackageDovecot), string(PackageDovecotCore)},
			Binaries: []string{string(PackageDovecot)},
		},
	})
}
