// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	Register(Tool{
		ID: ToolIMAPSTARTTLS, Name: "IMAP with STARTTLS", Kind: KindSTARTTLS, SupportedProtocol: SupportedIMAPSTARTTLS,
		Detection: Detection{Scheme: SchemeIMAP, Ports: []PortHint{{Port: 143, Proto: NetworkTCP, Hint: string(SchemeIMAP)}}, Banners: []string{"* OK", "* PREAUTH"}, STARTTLS: UpgradeIMAP},
		Checks:    []Check{startTLSOfferedCheck.With(), tlsGroups.With(), tlsVersions.With(), tlsCert.With()},
	})
}
