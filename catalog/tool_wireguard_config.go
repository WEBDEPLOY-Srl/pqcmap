// SPDX-License-Identifier: Apache-2.0

package catalog

var wireGuardPSKCheck = check(CheckWireGuardPSK, "WireGuard preshared keys", []int{2, 6},
	notes(spec(ReasonWireGuardPSKAllPeersPresent, "PresharedKey configured on every peer (mitigation; strength and runtime use not verified)", Pass, AnchorLocalPolicy, Warn, AnchorLocalPolicy), "", "Local policy: X25519 is flagged by advisory action 1; a PSK is not a CNSA mechanism"),
	spec(ReasonWireGuardPSKMissingOnPeers, "One or more peers have no PresharedKey", Fail, AnchorLocalPolicy, Fail, AnchorLocalPolicy),
	spec(ReasonWireGuardPSKNoPeers, "No peer sections found", Info, AnchorUnset, Info, AnchorUnset),
)

func init() {
	Register(Tool{ID: ToolWireGuardConfig, Name: "WireGuard configuration", Kind: KindLocal,
		Checks: []Check{wireGuardPSKCheck},
		Detection: Detection{
			Scheme:   AuditScheme(ToolWireGuardConfig),
			Ports:    []PortHint{{Port: 51820, Proto: NetworkUDP, Hint: "wireguard"}},
			STARTTLS: UpgradeNone,
			RootOnly: []string{"/etc/wireguard/*.conf"},
			Roots:    []string{"/etc/wireguard"},
			Packages: []string{"wireguard-tools"},
			Binaries: []string{"wg", "wg-quick"},
		}})
}
