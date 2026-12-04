// SPDX-License-Identifier: Apache-2.0
package tls

import (
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/tlsprobe"
)

func finding(check, reason string, o map[string]any) catalog.Finding {
	return catalog.Finding{Check: catalog.CheckID(check), Reason: catalog.Reason(reason), Observed: o}
}
func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
func IsWeakClassicalGroup(group string) bool { return group == "X25519" || group == "P-256" }

func containsMatching(xs []string, match func(string) bool) bool {
	for _, value := range xs {
		if match(value) {
			return true
		}
	}
	return false
}
func Groups(obs tlsprobe.Observation) []catalog.Finding {
	if obs.Baseline.Result != tlsprobe.Accepted {
		return nil
	}
	var out []catalog.Finding
	selected := obs.Baseline.SelectedGroup
	if strings.Contains(selected, "MLKEM") {
		code := "tls.groups.default_hybrid"
		if selected == "SecP384r1MLKEM1024" || selected == "MLKEM1024" {
			code = "tls.groups.default_hybrid_cnsa"
		}
		out = append(out, finding("tls.groups", code, map[string]any{"selectedGroup": selected}))
	} else if isClassical(selected) && len(obs.HybridAccepted) > 0 {
		out = append(out, finding("tls.groups", "tls.groups.default_classical_pq_available", map[string]any{"selectedGroup": selected, "hybridsAcceptedAlone": obs.HybridAccepted}))
	} else if isClassical(selected) && allRejected(obs.HybridAccepted, obs.Rejected, []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"}) {
		out = append(out, finding("tls.groups", "tls.groups.default_classical_no_pq", map[string]any{"selectedGroup": selected}))
	}
	if containsMatching(obs.ClassicalAccepted, IsWeakClassicalGroup) {
		out = append(out, finding("tls.groups", "tls.groups.classical_accepted_alone", map[string]any{"classicalAcceptedAlone": obs.ClassicalAccepted, "rejectedAlone": obs.Rejected, "hybridsAcceptedAlone": obs.HybridAccepted}))
	}
	if contains(obs.ClassicalAccepted, "P-384") {
		out = append(out, finding("tls.groups", "tls.groups.p384_accepted_alone", map[string]any{"classicalAcceptedAlone": obs.ClassicalAccepted}))
	}
	if contains(obs.ClassicalAccepted, "P-521") {
		out = append(out, finding("tls.groups", "tls.groups.p521_accepted_alone", map[string]any{"classicalAcceptedAlone": obs.ClassicalAccepted}))
	}
	if contains(obs.Rejected, "P-384") && contains(obs.Rejected, "P-521") {
		out = append(out, finding("tls.groups", "tls.groups.no_interim_fallback", map[string]any{"rejectedAlone": obs.Rejected}))
	}
	allClassical := true
	for _, g := range []string{"X25519", "P-256", "P-384", "P-521"} {
		if !contains(obs.Rejected, g) {
			allClassical = false
		}
	}
	if allClassical {
		out = append(out, finding("tls.groups", "tls.groups.pq_only", map[string]any{"rejectedAlone": obs.Rejected}))
	}
	if len(obs.Inconclusive) > 0 {
		names := make([]string, 0, len(obs.Inconclusive))
		for _, p := range obs.Inconclusive {
			names = append(names, p.Offered)
		}
		out = append(out, finding("tls.groups", "tls.groups.inconclusive", map[string]any{"inconclusive": names, "probes": obs.Inconclusive}))
	}
	return out
}
func isClassical(s string) bool { return s == "X25519" || strings.HasPrefix(s, "P-") }
func allRejected(accepted, rejected, groups []string) bool {
	for _, group := range groups {
		if contains(accepted, group) || !contains(rejected, group) {
			return false
		}
	}
	return true
}
func Versions(obs tlsprobe.Observation) []catalog.Finding {
	if obs.Baseline.Result != tlsprobe.Accepted {
		return []catalog.Finding{finding("tls.versions", "tls.versions.inconclusive", map[string]any{"errorCode": obs.ErrorCode})}
	}
	var out []catalog.Finding
	if obs.Baseline.Version != "1.3" {
		out = append(out, finding("tls.versions", "tls.versions.tls13_unsupported", map[string]any{"baselineVersion": obs.Baseline.Version}))
	}
	if obs.TLS12 == nil || obs.TLS12.Result == tlsprobe.Inconclusive {
		code := "protocol"
		if obs.TLS12 != nil && obs.TLS12.ErrorCode != "" {
			code = obs.TLS12.ErrorCode
		}
		return append(out, finding("tls.versions", "tls.versions.inconclusive", map[string]any{"errorCode": code}))
	}
	if obs.TLS12.Result == tlsprobe.Accepted {
		out = append(out, finding("tls.versions", "tls.versions.tls12_accepted", map[string]any{"tls12": "accepted"}))
		return out
	}
	if obs.Baseline.Version == "1.3" {
		out = append(out, finding("tls.versions", "tls.versions.tls13_only", map[string]any{"tls12": "rejected"}))
	}
	return out
}
func Certificate(obs tlsprobe.Observation) []catalog.Finding {
	if obs.Leaf == nil {
		return nil
	}
	k := obs.Leaf.KeyAlgorithm
	code := ""
	switch {
	case strings.Contains(k, "ML-DSA-87") || strings.Contains(k, "MLDSA87"):
		code = "tls.certificate.key_mldsa_87"
	case strings.Contains(k, "ML-DSA-44") || strings.Contains(k, "ML-DSA-65") || strings.Contains(k, "MLDSA44") || strings.Contains(k, "MLDSA65"):
		code = "tls.certificate.key_mldsa_44_or_65"
	case strings.HasPrefix(k, "RSA-"):
		bits, err := rsaBits(k)
		if err != nil {
			break
		}
		if bits < 2048 {
			code = "tls.certificate.key_rsa_below_2048"
		} else if bits < 3072 {
			code = "tls.certificate.key_rsa_2048_to_3071"
		} else {
			code = "tls.certificate.key_rsa_3072_or_more"
		}
	case k == "ECDSA P-384":
		code = "tls.certificate.key_p384"
	case k == "ECDSA P-521":
		code = "tls.certificate.key_p521"
	case k == "ECDSA P-256":
		code = "tls.certificate.key_p256"
	case strings.HasPrefix(k, "ECDSA P-"):
		code = "tls.certificate.key_other_ecdsa"
	case k == "Ed25519":
		code = "tls.certificate.key_ed25519"
	case k == "DSA":
		code = "tls.certificate.key_dsa"
	}
	var out []catalog.Finding
	if code != "" {
		out = append(out, finding("tls.certificate", code, map[string]any{"keyAlgorithm": k, "verifiedWithSystemRoots": obs.VerifiedWithSystemRoots}))
	}
	if strings.Contains(strings.ToUpper(obs.Leaf.SignatureAlgorithm), "SHA1") {
		out = append(out, finding("tls.certificate", "tls.certificate.signature_sha1", map[string]any{"signatureAlgorithm": obs.Leaf.SignatureAlgorithm}))
	}
	if strings.Contains(strings.ToUpper(obs.Leaf.SignatureAlgorithm), "MD5") {
		out = append(out, finding("tls.certificate", "tls.certificate.signature_md5", map[string]any{"signatureAlgorithm": obs.Leaf.SignatureAlgorithm}))
	}
	if len(obs.ChainKeyAlgorithms) > 0 && weakerChain(obs.Leaf.KeyAlgorithm, obs.ChainKeyAlgorithms) {
		out = append(out, finding("tls.certificate", "tls.certificate.chain_below_leaf", map[string]any{"chainKeyAlgorithms": obs.ChainKeyAlgorithms}))
	}
	return out
}
func weakerChain(leaf string, chain []string) bool {
	score := func(s string) int {
		switch {
		case strings.HasPrefix(s, "ML-DSA-") || strings.HasPrefix(s, "MLDSA"):
			return 100
		case strings.HasPrefix(s, "RSA-"):
			bits, err := rsaBits(s)
			if err != nil || bits < 2048 {
				return 1
			}
			if bits < 3072 {
				return 2
			}
			if bits < 4096 {
				return 4
			}
			if bits < 7680 {
				return 5
			}
			return 6
		case s == "ECDSA P-521":
			return 5
		case s == "ECDSA P-384":
			return 4
		case s == "ECDSA P-256", s == "Ed25519":
			return 2
		default:
			return 0
		}
	}
	for _, c := range chain {
		if score(c) < score(leaf) {
			return true
		}
	}
	return false
}
func rsaBits(algorithm string) (int, error) {
	value, ok := strings.CutPrefix(algorithm, "RSA-")
	if !ok {
		return 0, strconv.ErrSyntax
	}
	return strconv.Atoi(value)
}
