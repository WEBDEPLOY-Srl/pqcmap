// SPDX-License-Identifier: Apache-2.0

package catalog

const (
	ToolNginxConfig   ToolID = "nginx-config"
	ToolApacheConfig  ToolID = "apache-config"
	ToolHAProxyConfig ToolID = "haproxy-config"
	ToolOpenSSLCNF    ToolID = "openssl-cnf"
)

type packageName string

const PackageHAProxy packageName = "haproxy"

var tlsConfGroupCheck = check(CheckTLSConfGroups, "TLS key exchange groups in server configuration", []int{1, 2, 5},
	spec(ReasonTLSConfGroupsHybridCNSAListed, "A CNSA 2.0 hybrid group is configured", Pass, AnchorCNSA20, Pass, AnchorCNSA20),
	notes(spec(ReasonTLSConfGroupsHybridP384Only, "A hybrid group is configured with no classical group weaker than P-384", Pass, AnchorAdvisory2, Warn, AnchorCNSA20), "", "CNSA 2.0 specifies an ML-KEM-1024 hybrid"),
	notes(spec(ReasonTLSConfGroupsHybridWithWeak, "A hybrid group is configured with a weak classical fallback", Warn, AnchorAdvisory2, Fail, AnchorAdvisory2), "", "PP-26-4956 action 2 flags X25519 and P-256; weak fallbacks also include X448, brainpool curves, SM2 and ffdhe2048"),
	spec(ReasonTLSConfGroupsNoHybridListed, "No supported hybrid group is configured", Fail, AnchorAdvisory2, Fail, AnchorAdvisory2),
	notes(spec(ReasonTLSConfGroupsDefaultAssumed, "Group policy comes from the software default", Warn, AnchorAdvisory5, Fail, AnchorAdvisory2), "", "PP-26-4956 action 2 requires a hybrid group"),
	spec(ReasonTLSConfGroupsUnknownName, "A group name is unknown to this catalog", Error, AnchorUnset, Error, AnchorUnset),
	spec(ReasonTLSConfDirectiveUnparsed, "A recognized TLS directive could not be interpreted", Info, AnchorUnset, Info, AnchorUnset),
	spec(ReasonTLSConfValueUnresolved, "A TLS directive value could not be resolved", Info, AnchorUnset, Info, AnchorUnset),
)

var tlsConfProtocolsCheck = check(CheckTLSConfProtocols, "TLS protocol versions in server configuration", []int{2, 5},
	spec(ReasonTLSConfProtocolsTLS13Only, "Only TLS 1.3 is enabled", Pass, AnchorAdvisory2, Pass, AnchorAdvisory2),
	spec(ReasonTLSConfProtocolsTLS12Allowed, "TLS 1.2 is enabled", Warn, AnchorAdvisory2, Warn, AnchorCNSA10),
	spec(ReasonTLSConfProtocolsTLS11OrLowerAllowed, "TLS 1.1 or older is enabled", Fail, AnchorAdvisory2, Fail, AnchorAdvisory2),
	spec(ReasonTLSConfProtocolsDefaultAssumed, "Protocol policy comes from the software default", Info, AnchorAdvisory5, Info, AnchorAdvisory5),
)

var tlsConfDHCheck = check(CheckTLSConfDHParam, "Finite-field DH parameters in server configuration", []int{2},
	spec(ReasonTLSConfDHParamBelow3072, "Configured finite-field DH parameters are smaller than 3072 bits", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10),
	notes(spec(ReasonTLSConfDHParam3072OrMore, "Configured finite-field DH parameters are at least 3072 bits", Info, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 specifies 3072-bit finite-field DH; transition to post-quantum key establishment remains necessary"),
)

func tlsConfChecks() []Check {
	return []Check{tlsConfGroupCheck.With(), tlsConfProtocolsCheck.With(), tlsConfDHCheck.With()}
}

// postfixTLSConfChecks adds one row to the shared protocol check: TLS 1.2 on
// the opportunistic smtpd list is informational, while the mandatory smtpd
// list and the smtp client lists keep the shared tls12_allowed grade.
func postfixTLSConfChecks() []Check {
	protocols := tlsConfProtocolsCheck.With()
	opportunistic := spec(ReasonTLSConfProtocolsTLS12Opportunistic, "TLS 1.2 is enabled for opportunistic server TLS", Info, AnchorLocalPolicy, Info, AnchorLocalPolicy)
	var reasons []ReasonSpec
	for _, reason := range protocols.Reasons {
		reasons = append(reasons, reason)
		if reason.Code == ReasonTLSConfProtocolsTLS12Allowed {
			reasons = append(reasons, opportunistic)
		}
	}
	protocols.Reasons = reasons
	return []Check{tlsConfGroupCheck.With(), protocols, tlsConfDHCheck.With()}
}

func init() {
	CheckIDs = append(CheckIDs, CheckTLSConfGroups, CheckTLSConfProtocols, CheckTLSConfDHParam)
	ReasonCodes = append(ReasonCodes, ReasonTLSConfGroupsHybridCNSAListed, ReasonTLSConfGroupsHybridP384Only, ReasonTLSConfGroupsHybridWithWeak, ReasonTLSConfGroupsNoHybridListed, ReasonTLSConfGroupsDefaultAssumed, ReasonTLSConfGroupsUnknownName, ReasonTLSConfProtocolsTLS13Only, ReasonTLSConfProtocolsTLS12Allowed, ReasonTLSConfProtocolsTLS12Opportunistic, ReasonTLSConfProtocolsTLS11OrLowerAllowed, ReasonTLSConfProtocolsDefaultAssumed, ReasonTLSConfDHParamBelow3072, ReasonTLSConfDHParam3072OrMore, ReasonTLSConfDirectiveUnparsed, ReasonTLSConfValueUnresolved)
	LocalCheckIDs = append(LocalCheckIDs, CheckTLSConfGroups, CheckTLSConfProtocols, CheckTLSConfDHParam)
	LocalReasonCodes = append(LocalReasonCodes, ReasonTLSConfGroupsHybridCNSAListed, ReasonTLSConfGroupsHybridP384Only, ReasonTLSConfGroupsHybridWithWeak, ReasonTLSConfGroupsNoHybridListed, ReasonTLSConfGroupsDefaultAssumed, ReasonTLSConfGroupsUnknownName, ReasonTLSConfProtocolsTLS13Only, ReasonTLSConfProtocolsTLS12Allowed, ReasonTLSConfProtocolsTLS12Opportunistic, ReasonTLSConfProtocolsTLS11OrLowerAllowed, ReasonTLSConfProtocolsDefaultAssumed, ReasonTLSConfDHParamBelow3072, ReasonTLSConfDHParam3072OrMore, ReasonTLSConfDirectiveUnparsed, ReasonTLSConfValueUnresolved)
}
