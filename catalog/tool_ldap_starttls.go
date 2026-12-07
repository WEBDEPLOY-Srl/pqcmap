// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	Register(Tool{
		ID: ToolLDAPSTARTTLS, Name: "LDAP with StartTLS", Kind: KindSTARTTLS, SupportedProtocol: SupportedLDAPSTARTTLS,
		Detection: Detection{Scheme: SchemeLDAP, Ports: []PortHint{{Port: 389, Proto: NetworkTCP, Hint: string(SchemeLDAP)}}, Prelude: PreludeLDAPStartTLS, STARTTLS: UpgradeLDAP},
		Checks:    []Check{startTLSOfferedCheck.With(), tlsGroups.With(), tlsVersions.With(), tlsCert.With()},
	})
}
