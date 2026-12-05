// SPDX-License-Identifier: Apache-2.0
package tls

import (
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/tlsprobe"
)

func finding(check catalog.CheckID, reason catalog.Reason, o map[string]any) catalog.Finding {
	return catalog.Finding{Check: check, Reason: reason, Observed: o}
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
		code := catalog.ReasonTLSGroupsDefaultHybrid
		if selected == "SecP384r1MLKEM1024" || selected == "MLKEM1024" {
			code = catalog.ReasonTLSGroupsDefaultHybridCNSA
		}
		out = append(out, finding(catalog.CheckTLSGroups, code, map[string]any{string(catalog.EvidenceSelectedGroup): selected}))
	} else if isClassical(selected) && len(obs.HybridAccepted) > 0 {
		out = append(out, finding(catalog.CheckTLSGroups, catalog.ReasonTLSGroupsDefaultClassicalPQAvailable, map[string]any{string(catalog.EvidenceSelectedGroup): selected, string(catalog.EvidenceHybridsAcceptedAlone): obs.HybridAccepted}))
	} else if isClassical(selected) && allRejected(obs.HybridAccepted, obs.Rejected, []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"}) {
		out = append(out, finding(catalog.CheckTLSGroups, catalog.ReasonTLSGroupsDefaultClassicalNoPQ, map[string]any{string(catalog.EvidenceSelectedGroup): selected}))
	}
	if containsMatching(obs.ClassicalAccepted, IsWeakClassicalGroup) {
		out = append(out, finding(catalog.CheckTLSGroups, catalog.ReasonTLSGroupsClassicalAcceptedAlone, map[string]any{string(catalog.EvidenceClassicalAcceptedAlone): obs.ClassicalAccepted, string(catalog.EvidenceRejectedAlone): obs.Rejected, string(catalog.EvidenceHybridsAcceptedAlone): obs.HybridAccepted}))
	}
	if contains(obs.ClassicalAccepted, "P-384") {
		out = append(out, finding(catalog.CheckTLSGroups, catalog.ReasonTLSGroupsP384AcceptedAlone, map[string]any{string(catalog.EvidenceClassicalAcceptedAlone): obs.ClassicalAccepted}))
	}
	if contains(obs.ClassicalAccepted, "P-521") {
		out = append(out, finding(catalog.CheckTLSGroups, catalog.ReasonTLSGroupsP521AcceptedAlone, map[string]any{string(catalog.EvidenceClassicalAcceptedAlone): obs.ClassicalAccepted}))
	}
	if contains(obs.Rejected, "P-384") && contains(obs.Rejected, "P-521") {
		out = append(out, finding(catalog.CheckTLSGroups, catalog.ReasonTLSGroupsNoInterimFallback, map[string]any{string(catalog.EvidenceRejectedAlone): obs.Rejected}))
	}
	allClassical := true
	for _, g := range []string{"X25519", "P-256", "P-384", "P-521"} {
		if !contains(obs.Rejected, g) {
			allClassical = false
		}
	}
	if allClassical {
		out = append(out, finding(catalog.CheckTLSGroups, catalog.ReasonTLSGroupsPQOnly, map[string]any{string(catalog.EvidenceRejectedAlone): obs.Rejected}))
	}
	if len(obs.Inconclusive) > 0 {
		names := make([]string, 0, len(obs.Inconclusive))
		for _, p := range obs.Inconclusive {
			names = append(names, p.Offered)
		}
		out = append(out, finding(catalog.CheckTLSGroups, catalog.ReasonTLSGroupsInconclusive, map[string]any{string(catalog.EvidenceInconclusive): names, string(catalog.EvidenceProbes): obs.Inconclusive}))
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
		return []catalog.Finding{finding(catalog.CheckTLSVersions, catalog.ReasonTLSVersionsInconclusive, map[string]any{string(catalog.EvidenceErrorCode): obs.ErrorCode})}
	}
	var out []catalog.Finding
	if obs.Baseline.Version != tlsprobe.TLSVersion13 {
		out = append(out, finding(catalog.CheckTLSVersions, catalog.ReasonTLSVersionsTls13Unsupported, map[string]any{string(catalog.EvidenceBaselineVersion): obs.Baseline.Version}))
	}
	if obs.TLS12 == nil || obs.TLS12.Result == tlsprobe.Inconclusive {
		code := codes.CodeProtocol
		if obs.TLS12 != nil && obs.TLS12.ErrorCode != codes.CodeUnset {
			code = obs.TLS12.ErrorCode
		}
		return append(out, finding(catalog.CheckTLSVersions, catalog.ReasonTLSVersionsInconclusive, map[string]any{string(catalog.EvidenceErrorCode): code}))
	}
	if obs.TLS12.Result == tlsprobe.Accepted {
		out = append(out, finding(catalog.CheckTLSVersions, catalog.ReasonTLSVersionsTls12Accepted, map[string]any{string(catalog.EvidenceTLS12): string(tlsprobe.Accepted)}))
		return out
	}
	if obs.Baseline.Version == tlsprobe.TLSVersion13 {
		out = append(out, finding(catalog.CheckTLSVersions, catalog.ReasonTLSVersionsTls13Only, map[string]any{string(catalog.EvidenceTLS12): string(tlsprobe.Rejected)}))
	}
	return out
}
func Certificate(obs tlsprobe.Observation) []catalog.Finding {
	if obs.Leaf == nil {
		return nil
	}
	k := obs.Leaf.KeyAlgorithm
	var code catalog.Reason
	switch {
	case strings.Contains(k, "ML-DSA-87") || strings.Contains(k, "MLDSA87"):
		code = catalog.ReasonTLSCertificateKeyMLDSA87
	case strings.Contains(k, "ML-DSA-44") || strings.Contains(k, "ML-DSA-65") || strings.Contains(k, "MLDSA44") || strings.Contains(k, "MLDSA65"):
		code = catalog.ReasonTLSCertificateKeyMLDSA44Or65
	case strings.HasPrefix(k, "RSA-"):
		bits, err := rsaBits(k)
		if err != nil {
			break
		}
		if bits < 2048 {
			code = catalog.ReasonTLSCertificateKeyRSABelow2048
		} else if bits < 3072 {
			code = catalog.ReasonTLSCertificateKeyRSA2048To3071
		} else {
			code = catalog.ReasonTLSCertificateKeyRSA3072OrMore
		}
	case k == "ECDSA P-384":
		code = catalog.ReasonTLSCertificateKeyP384
	case k == "ECDSA P-521":
		code = catalog.ReasonTLSCertificateKeyP521
	case k == "ECDSA P-256":
		code = catalog.ReasonTLSCertificateKeyP256
	case strings.HasPrefix(k, "ECDSA P-"):
		code = catalog.ReasonTLSCertificateKeyOtherEcdsa
	case k == "Ed25519":
		code = catalog.ReasonTLSCertificateKeyEd25519
	case k == "DSA":
		code = catalog.ReasonTLSCertificateKeyDsa
	}
	var out []catalog.Finding
	if code != "" {
		out = append(out, finding(catalog.CheckTLSCertificate, code, map[string]any{string(catalog.EvidenceKeyAlgorithm): k, string(catalog.EvidenceVerifiedWithSystemRoots): obs.VerifiedWithSystemRoots}))
	}
	if strings.Contains(strings.ToUpper(obs.Leaf.SignatureAlgorithm), "SHA1") {
		out = append(out, finding(catalog.CheckTLSCertificate, catalog.ReasonTLSCertificateSignatureSHA1, map[string]any{string(catalog.EvidenceSignatureAlgorithm): obs.Leaf.SignatureAlgorithm}))
	}
	if strings.Contains(strings.ToUpper(obs.Leaf.SignatureAlgorithm), "MD5") {
		out = append(out, finding(catalog.CheckTLSCertificate, catalog.ReasonTLSCertificateSignatureMD, map[string]any{string(catalog.EvidenceSignatureAlgorithm): obs.Leaf.SignatureAlgorithm}))
	}
	if len(obs.ChainKeyAlgorithms) > 0 && weakerChain(obs.Leaf.KeyAlgorithm, obs.ChainKeyAlgorithms) {
		out = append(out, finding(catalog.CheckTLSCertificate, catalog.ReasonTLSCertificateChainBelowLeaf, map[string]any{string(catalog.EvidenceChainKeyAlgorithms): obs.ChainKeyAlgorithms}))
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
