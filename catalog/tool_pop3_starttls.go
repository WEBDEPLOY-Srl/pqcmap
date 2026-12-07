// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	Register(Tool{
		ID: ToolPOP3STARTTLS, Name: "POP3 with STLS", Kind: KindSTARTTLS, SupportedProtocol: SupportedPOP3STARTTLS,
		Detection: Detection{Scheme: SchemePOP3, Ports: []PortHint{{Port: 110, Proto: NetworkTCP, Hint: string(SchemePOP3)}}, STARTTLS: UpgradePOP3},
		Checks:    []Check{startTLSOfferedCheck.With(), tlsGroups.With(), tlsVersions.With(), tlsCert.With()},
		Closes:    []CoverageProtocol{ProtocolPOP3STLS},
	})
}
