// SPDX-License-Identifier: Apache-2.0

package catalog

const ToolPostfixConfig ToolID = "postfix-config"
const packagePostfix packageName = "postfix"

func init() {
	ToolIDs = append(ToolIDs, ToolPostfixConfig)
	Register(Tool{
		ID: ToolPostfixConfig, Name: "Postfix TLS configuration", Kind: KindLocal,
		Checks: postfixTLSConfChecks(),
		Detection: Detection{
			Scheme:      AuditScheme(ToolPostfixConfig),
			ConfigFiles: []string{"/etc/postfix/main.cf", "/etc/postfix/master.cf"},
			Roots:       []string{"/etc/postfix"},
			Packages:    []string{string(packagePostfix)},
			Binaries:    []string{string(packagePostfix)},
		},
	})
}
