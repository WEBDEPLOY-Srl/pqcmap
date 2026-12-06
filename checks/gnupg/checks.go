// SPDX-License-Identifier: Apache-2.0

// Package gnupg grades the algorithms of the keys in a GnuPG keyring, one
// finding per key, identified by its public 16-hex key id.
package gnupg

import (
	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/gnupg"
)

// ReasonFor maps a key class to its reason. Every class outside the mapping
// is pq_composite_unknown.
func ReasonFor(c gnupg.Class) catalog.Reason {
	switch c {
	case gnupg.ClassMLKEM1024:
		return catalog.ReasonGnuPGKeysPQCompositeMLKEM1024
	case gnupg.ClassMLKEM768:
		return catalog.ReasonGnuPGKeysPQCompositeMLKEM768
	case gnupg.ClassMLDSA87:
		return catalog.ReasonGnuPGKeysPQCompositeMLDSA87
	case gnupg.ClassMLDSA65Or44:
		return catalog.ReasonGnuPGKeysPQCompositeMLDSA65Or44
	case gnupg.ClassRSA3072Plus:
		return catalog.ReasonGnuPGKeysRSA3072OrMore
	case gnupg.ClassRSABelow3072:
		return catalog.ReasonGnuPGKeysRSABelow3072
	case gnupg.ClassP384:
		return catalog.ReasonGnuPGKeysP384
	case gnupg.ClassP521:
		return catalog.ReasonGnuPGKeysP521
	case gnupg.ClassCurve25519:
		return catalog.ReasonGnuPGKeysCurve25519
	case gnupg.ClassP256:
		return catalog.ReasonGnuPGKeysP256
	case gnupg.ClassDSAOrElgamal:
		return catalog.ReasonGnuPGKeysDSAOrElgamal
	}
	return catalog.ReasonGnuPGKeysPQCompositeUnknown
}

// Keys returns the gnupg.keys findings of a listing.
func Keys(l gnupg.Listing) []catalog.Finding {
	var out []catalog.Finding
	for _, k := range l.Keys {
		observed := map[string]any{
			string(catalog.EvidenceKeyID):       k.KeyID,
			string(catalog.EvidenceKeyRole):     string(k.Type),
			string(catalog.EvidenceAlgorithmID): int(k.Algorithm),
			string(catalog.EvidenceKeyLength):   k.Length,
		}
		if k.Curve != "" {
			observed[string(catalog.EvidenceCurveName)] = k.Curve
		}
		if k.Capabilities != "" {
			observed[string(catalog.EvidenceCapabilities)] = k.Capabilities
		}
		out = append(out, catalog.Finding{Check: catalog.CheckGnuPGKeys, Reason: ReasonFor(k.Class), Observed: observed})
		if k.NoExpiry {
			out = append(out, catalog.Finding{Check: catalog.CheckGnuPGKeys, Reason: catalog.ReasonGnuPGKeysNoExpiry, Observed: map[string]any{
				string(catalog.EvidenceKeyID):   k.KeyID,
				string(catalog.EvidenceKeyRole): string(k.Type),
			}})
		}
	}
	return out
}
