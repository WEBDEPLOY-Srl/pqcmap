// SPDX-License-Identifier: Apache-2.0

// Package caddy grades the TLS settings of a Caddy configuration: curves,
// protocol versions and certificate key types. Findings are aggregated per
// reason and list the sites they apply to.
package caddy

import (
	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/caddyfile"
)

// reasonOrder is the order findings are emitted in.
var reasonOrder = []catalog.Reason{
	catalog.ReasonCaddyTLSCurvesUnset, catalog.ReasonCaddyTLSCurvesHybridP384Only, catalog.ReasonCaddyTLSCurvesIncludeWeak,
	catalog.ReasonCaddyTLSCurvesNoHybrid, catalog.ReasonCaddyTLSKeyTypeDefault, catalog.ReasonCaddyTLSKeyTypeP384OrRSA4096,
	catalog.ReasonCaddyTLSKeyTypeEd25519, catalog.ReasonCaddyTLSKeyTypeRSA2048, catalog.ReasonCaddyTLSProtocolsAllowTLS12,
	catalog.ReasonCaddyTLSProtocolsTLS13Only,
}

// CurvesReason classifies a site's curves; ok is false when the setting
// holds a value the audit cannot resolve (a placeholder, a typo, a missing
// value), so that no grade rests on a guess.
func CurvesReason(s caddyfile.Site) (catalog.Reason, bool) {
	if s.CurvesUnknown {
		return "", false
	}
	if !s.CurvesSet {
		return catalog.ReasonCaddyTLSCurvesUnset, true
	}
	if len(s.Curves) == 0 {
		return "", false
	}
	hybrid := false
	for _, c := range s.Curves {
		switch c {
		case caddyfile.CurveX25519, caddyfile.CurveSecp256r1:
			return catalog.ReasonCaddyTLSCurvesIncludeWeak, true
		case caddyfile.CurveX25519MLKEM768:
			hybrid = true
		}
	}
	if hybrid {
		return catalog.ReasonCaddyTLSCurvesHybridP384Only, true
	}
	return catalog.ReasonCaddyTLSCurvesNoHybrid, true
}

// KeyTypeReason classifies the certificate key type of a site or policy;
// ok is false when the key type cannot be resolved.
func KeyTypeReason(s caddyfile.Site) (catalog.Reason, bool) {
	if s.KeyTypeUnknown {
		return "", false
	}
	switch s.KeyType {
	case caddyfile.KeyTypeP384, caddyfile.KeyTypeRSA4096:
		return catalog.ReasonCaddyTLSKeyTypeP384OrRSA4096, true
	case caddyfile.KeyTypeEd25519:
		return catalog.ReasonCaddyTLSKeyTypeEd25519, true
	case caddyfile.KeyTypeRSA2048:
		return catalog.ReasonCaddyTLSKeyTypeRSA2048, true
	}
	return catalog.ReasonCaddyTLSKeyTypeDefault, true
}

// ProtocolsReason classifies the minimum TLS version of a site; ok is false
// when the protocols setting cannot be resolved.
func ProtocolsReason(s caddyfile.Site) (catalog.Reason, bool) {
	if s.ProtocolsUnknown {
		return "", false
	}
	if s.MinProtocol == caddyfile.ProtocolTLS13 {
		return catalog.ReasonCaddyTLSProtocolsTLS13Only, true
	}
	return catalog.ReasonCaddyTLSProtocolsAllowTLS12, true
}

// TLS returns the caddy.tls findings of one configuration. Site labels and
// unknown values must already be sanitized. A dimension whose value cannot
// be resolved is left out for that site; an incomplete parse yields no
// findings at all.
func TLS(cfg caddyfile.Config) []catalog.Finding {
	if cfg.Incomplete() {
		return nil
	}
	sites := map[catalog.Reason][]string{}
	curves := map[catalog.Reason][]string{}
	keyTypes := map[catalog.Reason][]string{}
	var unknown []string
	for _, s := range cfg.Sites {
		for _, u := range s.Unknown {
			unknown = appendUnique(unknown, u)
		}
		if r, ok := CurvesReason(s); ok {
			sites[r] = append(sites[r], s.Label)
			for _, c := range s.Curves {
				curves[r] = appendUnique(curves[r], string(c))
			}
		}
		if r, ok := ProtocolsReason(s); ok {
			sites[r] = append(sites[r], s.Label)
		}
	}
	for _, p := range cfg.KeyTypePolicies {
		for _, u := range p.Unknown {
			unknown = appendUnique(unknown, u)
		}
		r, ok := KeyTypeReason(p)
		if !ok {
			continue
		}
		sites[r] = append(sites[r], p.Label)
		if p.KeyType != caddyfile.KeyTypeUnset {
			keyTypes[r] = appendUnique(keyTypes[r], string(p.KeyType))
		}
	}
	manual := caddyfile.ManualCertSites(cfg)
	var out []catalog.Finding
	for _, r := range reasonOrder {
		if len(sites[r]) == 0 {
			continue
		}
		observed := map[string]any{string(catalog.EvidenceSites): sites[r]}
		if len(curves[r]) > 0 {
			observed[string(catalog.EvidenceCurves)] = curves[r]
		}
		if len(keyTypes[r]) > 0 {
			observed[string(catalog.EvidenceKeyType)] = keyTypes[r]
		}
		if len(manual) > 0 {
			observed[string(catalog.EvidenceManualCertSites)] = manual
		}
		if len(unknown) > 0 {
			observed[string(catalog.EvidenceUnknownValues)] = unknown
		}
		out = append(out, catalog.Finding{Check: catalog.CheckCaddyTLS, Reason: r, Observed: observed})
	}
	return out
}

func appendUnique(list []string, v string) []string {
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}
