// SPDX-License-Identifier: Apache-2.0

package catalog

var caddyTLSCheck = check(CheckCaddyTLS, "Caddy TLS configuration", []int{1, 2, 3, 5},
	notes(spec(ReasonCaddyTLSCurvesUnset, "No curves set; the default list accepts X25519 and P-256 alone", Warn, AnchorAdvisory5, Fail, AnchorAdvisory2), "", "PP-26-4956 action 2: remove weaker curves; the default list accepts X25519 and P-256 alone"),
	notes(spec(ReasonCaddyTLSCurvesHybridP384Only, "x25519mlkem768 listed with no classical curve weaker than P-384", Pass, AnchorAdvisory2, Warn, AnchorCNSA20), "", "CNSA 2.0 specifies ML-KEM-1024; x25519mlkem768 uses ML-KEM-768"),
	notes(spec(ReasonCaddyTLSCurvesIncludeWeak, "x25519 or secp256r1 listed in curves", Warn, AnchorAdvisory2, Fail, AnchorAdvisory2), "", "PP-26-4956 action 2: remove weaker curves; X25519 and P-256 are not CNSA-approved"),
	spec(ReasonCaddyTLSCurvesNoHybrid, "curves set without x25519mlkem768", Fail, AnchorAdvisory2, Fail, AnchorAdvisory2),
	notes(spec(ReasonCaddyTLSKeyTypeDefault, "Certificates use the default P-256 key type", Warn, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256"),
	notes(spec(ReasonCaddyTLSKeyTypeP384OrRSA4096, "Certificates use P-384 or RSA-4096 keys", Pass, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 permits P-384 and RSA-4096 keys; CNSA 2.0 specifies ML-DSA-87"),
	notes(spec(ReasonCaddyTLSKeyTypeEd25519, "Certificates use Ed25519 keys", Warn, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags EdDSA, including Ed25519"),
	notes(spec(ReasonCaddyTLSKeyTypeRSA2048, "Certificates use RSA-2048 keys", Warn, AnchorAdvisory3, Fail, AnchorCNSA10), "", "CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller"),
	spec(ReasonCaddyTLSProtocolsAllowTLS12, "TLS 1.2 allowed", Warn, AnchorAdvisory2, Warn, AnchorCNSA10),
	spec(ReasonCaddyTLSProtocolsTLS13Only, "TLS 1.3 only", Pass, AnchorAdvisory2, Pass, AnchorAdvisory2),
)

func init() {
	Register(Tool{ID: ToolCaddyfile, Name: "Caddy configuration", Kind: KindLocal,
		Checks: []Check{caddyTLSCheck},
		Detection: Detection{
			Scheme:      AuditScheme(ToolCaddyfile),
			Ports:       []PortHint{{Port: 2019, Proto: NetworkTCP, Hint: "caddy-admin"}},
			STARTTLS:    UpgradeNone,
			ConfigFiles: []string{"/etc/caddy/Caddyfile", "/etc/caddy/conf.d/*", "/etc/caddy/*.json"},
			RootOnly:    []string{"/var/lib/caddy/.config/caddy/autosave.json"},
			Roots:       []string{"/etc/caddy", "/var/lib/caddy"},
			Packages:    []string{"caddy"},
			Binaries:    []string{"caddy"},
		}})
}
