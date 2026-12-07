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
		ID: ToolPGSQLTLS, Name: "PostgreSQL with SSLRequest", Kind: KindSTARTTLS, SupportedProtocol: SupportedPGSQLTLS,
		Detection: Detection{Scheme: SchemePGSQL, Ports: []PortHint{{Port: 5432, Proto: NetworkTCP, Hint: string(PortHintPostgreSQL)}}, Prelude: PreludePGSQLSSLRequest, STARTTLS: UpgradePGSQL},
		Checks:    []Check{startTLSOfferedCheck.With(), tlsGroups.With(), tlsVersions.With(tls12), tlsCert.With()},
		Closes:    []CoverageProtocol{ProtocolPostgreSQLTLS},
	})
}
