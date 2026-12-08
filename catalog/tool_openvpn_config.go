// SPDX-License-Identifier: Apache-2.0

package catalog

const ToolOpenVPNConfig ToolID = "openvpn-config"
const packageOpenVPN packageName = "openvpn"

const CheckOpenVPNTLSCrypt CheckID = "openvpn.tlscrypt"

const (
	ReasonOpenVPNTLSCryptPresent Reason = "openvpn.tlscrypt.present"
	ReasonOpenVPNTLSCryptAbsent  Reason = "openvpn.tlscrypt.absent"
)

var openVPNTLSCryptCheck = check(CheckOpenVPNTLSCrypt, "OpenVPN control channel encryption", []int{2, 6},
	notes(spec(ReasonOpenVPNTLSCryptPresent, "tls-crypt or tls-crypt-v2 wraps the control channel (mitigation; key strength and runtime use not verified)", Pass, AnchorLocalPolicy, Warn, AnchorLocalPolicy), "", "Local policy: tls-crypt is a symmetric pre-shared-key wrapper (AES-256-CTR, HMAC-SHA256), not a CNSA 2.0 key-establishment mechanism"),
	spec(ReasonOpenVPNTLSCryptAbsent, "Neither tls-crypt nor tls-crypt-v2 is set", Info, AnchorUnset, Info, AnchorUnset),
)

func openVPNChecks() []Check {
	return append(tlsConfChecks(), openVPNTLSCryptCheck.With())
}

func init() {
	ToolIDs = append(ToolIDs, ToolOpenVPNConfig)
	CheckIDs = append(CheckIDs, CheckOpenVPNTLSCrypt)
	ReasonCodes = append(ReasonCodes, ReasonOpenVPNTLSCryptPresent, ReasonOpenVPNTLSCryptAbsent)
	LocalCheckIDs = append(LocalCheckIDs, CheckOpenVPNTLSCrypt)
	LocalReasonCodes = append(LocalReasonCodes, ReasonOpenVPNTLSCryptPresent, ReasonOpenVPNTLSCryptAbsent)
	Register(Tool{
		ID: ToolOpenVPNConfig, Name: "OpenVPN TLS configuration", Kind: KindLocal,
		Checks: openVPNChecks(),
		Detection: Detection{
			Scheme:      AuditScheme(ToolOpenVPNConfig),
			ConfigFiles: []string{"/etc/openvpn/server/*.conf", "/etc/openvpn/*.conf"},
			RootOnly:    []string{"/etc/openvpn/client/*.conf"},
			Roots:       []string{"/etc/openvpn"},
			Packages:    []string{string(packageOpenVPN)},
			Binaries:    []string{string(packageOpenVPN)},
		},
	})
}
