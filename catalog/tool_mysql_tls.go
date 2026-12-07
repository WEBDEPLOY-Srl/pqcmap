// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	tls12 := ReasonSpec{
		Code:     ReasonTLSVersionsTls12Accepted,
		Summary:  "TLS 1.2 accepted",
		Outcomes: map[Profile]Outcome{Pragmatic: Warn, CNSA: Warn},
		Anchors:  map[Profile]Anchor{Pragmatic: AnchorAdvisory2, CNSA: AnchorAdvisory2},
	}
	Register(Tool{
		ID: ToolMySQLTLS, Name: "MySQL TLS", Kind: KindSTARTTLS, SupportedProtocol: SupportedMySQLTLS,
		Detection: Detection{Scheme: SchemeMySQL, Ports: []PortHint{{Port: 3306, Proto: NetworkTCP, Hint: string(PortHintMySQL)}}, STARTTLS: UpgradeMySQL},
		Checks:    []Check{startTLSOfferedCheck.With(), tlsGroups.With(), tlsVersions.With(tls12), tlsCert.With()},
		Closes:    []CoverageProtocol{ProtocolMySQLTLS},
	})
}
