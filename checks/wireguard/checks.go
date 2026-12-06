// SPDX-License-Identifier: Apache-2.0

// Package wireguard grades whether every WireGuard peer has a preshared
// key. Peers are identified by index; no key value is ever involved.
package wireguard

import (
	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/wireguard"
)

// PSK returns the wireguard.psk finding for one configuration. A peer with a
// malformed or repeated PresharedKey counts as one without.
func PSK(s wireguard.Summary) []catalog.Finding {
	f := func(reason catalog.Reason, observed map[string]any) []catalog.Finding {
		return []catalog.Finding{{Check: catalog.CheckWireGuardPSK, Reason: reason, Observed: observed}}
	}
	switch {
	case s.Peers == 0 && s.PeersOmitted == 0:
		return f(catalog.ReasonWireGuardPSKNoPeers, map[string]any{string(catalog.EvidencePeerCount): 0})
	case s.WithoutPSK == 0 && s.PeersOmitted > 0:
		// Peers past the cap were not read: all_peers_present would be a
		// guess, so the grade is withheld (the audit reports the cap).
		return nil
	case s.WithoutPSK == 0:
		return f(catalog.ReasonWireGuardPSKAllPeersPresent, map[string]any{string(catalog.EvidencePeerCount): s.Peers})
	}
	observed := map[string]any{
		string(catalog.EvidencePeerCount):        s.Peers,
		string(catalog.EvidencePeersWithoutPSK):  s.WithoutPSK,
		string(catalog.EvidencePeerIndexesNoPSK): s.IndexesNoPSK,
	}
	if s.IndexesOmitted > 0 {
		observed[string(catalog.EvidenceTruncated)] = s.IndexesOmitted
	}
	if s.PeersOmitted > 0 {
		observed[string(catalog.EvidencePeersOmitted)] = s.PeersOmitted
	}
	return f(catalog.ReasonWireGuardPSKMissingOnPeers, observed)
}
