// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	smtpTLS12 := ReasonSpec{
		Code:     ReasonTLSVersionsTls12Accepted,
		Summary:  "TLS 1.2 accepted",
		Outcomes: map[Profile]Outcome{Pragmatic: Info, CNSA: Info},
		Anchors:  map[Profile]Anchor{Pragmatic: AnchorAdvisory2, CNSA: AnchorAdvisory2},
		Notes:    map[Profile]string{Pragmatic: "PP-26-4956 action 2: SMTP peers negotiate TLS opportunistically and many senders still need TLS 1.2; the advisory allows TLS 1.2 where TLS 1.3 is not possible", CNSA: "PP-26-4956 action 2: SMTP peers negotiate TLS opportunistically and many senders still need TLS 1.2; the advisory allows TLS 1.2 where TLS 1.3 is not possible"},
	}
	Register(Tool{
		ID: ToolSMTPSTARTTLS, Name: "SMTP with STARTTLS", Kind: KindSTARTTLS, SupportedProtocol: SupportedSMTPSTARTTLS,
		Detection: Detection{Scheme: SchemeSMTP, Ports: []PortHint{{Port: 25, Proto: NetworkTCP, Hint: string(SchemeSMTP)}, {Port: 587, Proto: NetworkTCP, Hint: "submission"}}, Banners: []string{"220"}, STARTTLS: UpgradeSMTP},
		Checks:    []Check{startTLSOfferedCheck.With(), tlsGroups.With(), tlsVersions.With(smtpTLS12), tlsCert.With()},
	})
}
