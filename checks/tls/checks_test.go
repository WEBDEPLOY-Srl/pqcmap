// SPDX-License-Identifier: Apache-2.0
package tls

import (
	"fmt"
	"reflect"
	"sort"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/tlsprobe"
)

func TestGroupsExactReasonSets(t *testing.T) {
	cases := []struct {
		name        string
		observation tlsprobe.Observation
		want        []catalog.Reason
	}{
		{"hybrid default", groupObservation("X25519MLKEM768", nil, nil, nil, nil), []catalog.Reason{catalog.ReasonTLSGroupsDefaultHybrid}},
		{"CNSA hybrid default", groupObservation("MLKEM1024", nil, nil, nil, nil), []catalog.Reason{catalog.ReasonTLSGroupsDefaultHybridCNSA}},
		{"classical default with hybrid", groupObservation("X25519", []string{"X25519MLKEM768"}, nil, nil, nil), []catalog.Reason{catalog.ReasonTLSGroupsDefaultClassicalPQAvailable}},
		{"classical default without hybrid", groupObservation("X25519", nil, []string{"X25519"}, []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"}, nil), []catalog.Reason{catalog.ReasonTLSGroupsDefaultClassicalNoPQ, catalog.ReasonTLSGroupsClassicalAcceptedAlone}},
		{"P-384 and P-521 accepted", groupObservation("X25519MLKEM768", nil, []string{"P-384", "P-521"}, nil, nil), []catalog.Reason{catalog.ReasonTLSGroupsDefaultHybrid, catalog.ReasonTLSGroupsP384AcceptedAlone, catalog.ReasonTLSGroupsP521AcceptedAlone}},
		{"classical groups rejected", groupObservation("X25519MLKEM768", nil, nil, []string{"X25519", "P-256", "P-384", "P-521"}, nil), []catalog.Reason{catalog.ReasonTLSGroupsDefaultHybrid, catalog.ReasonTLSGroupsNoInterimFallback, catalog.ReasonTLSGroupsPQOnly}},
		{"inconclusive membership", groupObservation("X25519MLKEM768", nil, nil, nil, []string{"P-521"}), []catalog.Reason{catalog.ReasonTLSGroupsDefaultHybrid, catalog.ReasonTLSGroupsInconclusive}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := findingReasons(Groups(tc.observation))
			if !reflect.DeepEqual(got, sortedReasons(tc.want)) {
				t.Fatalf("reasons = %v, want %v", got, sortedReasons(tc.want))
			}
		})
	}
}

func TestVersionsExactReasonSets(t *testing.T) {
	cases := []struct {
		name        string
		observation tlsprobe.Observation
		want        []catalog.Reason
	}{
		{"TLS 1.3 only", tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13}, TLS12: &tlsprobe.Probe{Result: tlsprobe.Rejected}}, []catalog.Reason{catalog.ReasonTLSVersionsTls13Only}},
		{"TLS 1.2 accepted", tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13}, TLS12: &tlsprobe.Probe{Result: tlsprobe.Accepted}}, []catalog.Reason{catalog.ReasonTLSVersionsTls12Accepted}},
		{"TLS 1.3 unsupported with TLS 1.2 accepted", tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion12}, TLS12: &tlsprobe.Probe{Result: tlsprobe.Accepted}}, []catalog.Reason{catalog.ReasonTLSVersionsTls12Accepted, catalog.ReasonTLSVersionsTls13Unsupported}},
		{
			"TLS 1.3 unsupported with TLS 1.2 inconclusive",
			tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion12}, TLS12: &tlsprobe.Probe{Result: tlsprobe.Inconclusive, ErrorCode: codes.CodeTimeout}},
			[]catalog.Reason{catalog.ReasonTLSVersionsInconclusive, catalog.ReasonTLSVersionsTls13Unsupported},
		},
		{"baseline failure", tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Inconclusive}, ErrorCode: codes.CodeDNS}, []catalog.Reason{catalog.ReasonTLSVersionsInconclusive}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := findingReasons(Versions(tc.observation))
			if !reflect.DeepEqual(got, sortedReasons(tc.want)) {
				t.Fatalf("reasons = %v, want %v", got, sortedReasons(tc.want))
			}
		})
	}
}

func TestCertificateExactReasonSets(t *testing.T) {
	cases := []struct {
		name  string
		leaf  *tlsprobe.Leaf
		chain []string
		want  []catalog.Reason
	}{
		{"ML-DSA-87", &tlsprobe.Leaf{KeyAlgorithm: "ML-DSA-87"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyMLDSA87}},
		{"ML-DSA-65", &tlsprobe.Leaf{KeyAlgorithm: "ML-DSA-65"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyMLDSA44Or65}},
		{"RSA-4096", &tlsprobe.Leaf{KeyAlgorithm: "RSA-4096"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyRSA3072OrMore}},
		{"P-384", &tlsprobe.Leaf{KeyAlgorithm: "ECDSA P-384"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyP384}},
		{"P-521", &tlsprobe.Leaf{KeyAlgorithm: "ECDSA P-521"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyP521}},
		{"P-256", &tlsprobe.Leaf{KeyAlgorithm: "ECDSA P-256"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyP256}},
		{"other curve", &tlsprobe.Leaf{KeyAlgorithm: "ECDSA P-224"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyOtherEcdsa}},
		{"Ed25519", &tlsprobe.Leaf{KeyAlgorithm: "Ed25519"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyEd25519}},
		{"DSA", &tlsprobe.Leaf{KeyAlgorithm: "DSA"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyDsa}},
		{"RSA-2048", &tlsprobe.Leaf{KeyAlgorithm: "RSA-2048"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyRSA2048To3071}},
		{"RSA below 2048", &tlsprobe.Leaf{KeyAlgorithm: "RSA-1024"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyRSABelow2048}},
		{"SHA-1", &tlsprobe.Leaf{KeyAlgorithm: "RSA-3072", SignatureAlgorithm: "SHA1-RSA"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyRSA3072OrMore, catalog.ReasonTLSCertificateSignatureSHA1}},
		{"MD5", &tlsprobe.Leaf{KeyAlgorithm: "RSA-3072", SignatureAlgorithm: "MD5-RSA"}, nil, []catalog.Reason{catalog.ReasonTLSCertificateKeyRSA3072OrMore, catalog.ReasonTLSCertificateSignatureMD}},
		{"weaker intermediate", &tlsprobe.Leaf{KeyAlgorithm: "ML-DSA-65"}, []string{"RSA-2048"}, []catalog.Reason{catalog.ReasonTLSCertificateKeyMLDSA44Or65, catalog.ReasonTLSCertificateChainBelowLeaf}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obs := tlsprobe.Observation{Leaf: tc.leaf, ChainKeyAlgorithms: tc.chain}
			got := findingReasons(Certificate(obs))
			if !reflect.DeepEqual(got, sortedReasons(tc.want)) {
				t.Fatalf("reasons = %v, want %v", got, sortedReasons(tc.want))
			}
		})
	}
}

func groupObservation(selected string, hybrids, classical, rejected, inconclusive []string) tlsprobe.Observation {
	obs := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: selected}, HybridAccepted: hybrids, ClassicalAccepted: classical, Rejected: rejected}
	for _, name := range inconclusive {
		obs.Inconclusive = append(obs.Inconclusive, tlsprobe.Probe{Offered: name, Result: tlsprobe.Inconclusive, ErrorCode: codes.CodeTimeout})
	}
	return obs
}
func findingReasons(findings []catalog.Finding) []catalog.Reason {
	reasons := make([]catalog.Reason, 0, len(findings))
	for _, finding := range findings {
		reasons = append(reasons, finding.Reason)
	}
	sort.Slice(reasons, func(i, j int) bool { return reasons[i] < reasons[j] })
	return reasons
}
func sortedReasons(reasons []catalog.Reason) []catalog.Reason {
	out := append([]catalog.Reason(nil), reasons...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func TestCertificateRSA2048BucketCoversTheFullRange(t *testing.T) {
	for _, bits := range []int{2048, 2049, 3071} {
		t.Run(fmt.Sprint(bits), func(t *testing.T) {
			findings := Certificate(tlsprobe.Observation{Leaf: &tlsprobe.Leaf{KeyAlgorithm: fmt.Sprintf("RSA-%d", bits)}})
			if len(findings) != 1 || findings[0].Reason != catalog.ReasonTLSCertificateKeyRSA2048To3071 {
				t.Fatalf("RSA-%d findings: %+v", bits, findings)
			}
		})
	}
}

func TestCertificateRSA3072BucketStartsAt3072(t *testing.T) {
	for _, bits := range []int{3072, 3584, 4096, 8192} {
		findings := Certificate(tlsprobe.Observation{Leaf: &tlsprobe.Leaf{KeyAlgorithm: fmt.Sprintf("RSA-%d", bits)}})
		if len(findings) != 1 || findings[0].Reason != catalog.ReasonTLSCertificateKeyRSA3072OrMore {
			t.Errorf("RSA-%d findings: %+v", bits, findings)
		}
	}
}

func TestWeakerChainUsesAlgorithmStrength(t *testing.T) {
	cases := []struct {
		name  string
		leaf  string
		chain []string
		want  bool
	}{
		{"ML-DSA intermediate above P-256 leaf", "ECDSA P-256", []string{"ML-DSA-65"}, false},
		{"RSA-2048 intermediate below ML-DSA leaf", "ML-DSA-65", []string{"RSA-2048"}, true},
		{"RSA-8192 intermediate above P-521 leaf", "ECDSA P-521", []string{"RSA-8192"}, false},
		{"RSA-3584 intermediate at P-384 strength", "ECDSA P-384", []string{"RSA-3584"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := weakerChain(tc.leaf, tc.chain); got != tc.want {
				t.Fatalf("weakerChain(%q, %v) = %v, want %v", tc.leaf, tc.chain, got, tc.want)
			}
		})
	}
}

func TestTLS13UnsupportedSurvivesInconclusiveTLS12Probe(t *testing.T) {
	findings := Versions(tlsprobe.Observation{
		Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion12},
		TLS12:    &tlsprobe.Probe{Result: tlsprobe.Inconclusive, ErrorCode: codes.CodeTimeout},
	})
	want := []catalog.Reason{catalog.ReasonTLSVersionsTls13Unsupported, catalog.ReasonTLSVersionsInconclusive}
	if len(findings) != len(want) {
		t.Fatalf("findings = %+v, want %v", findings, want)
	}
	for i := range want {
		if findings[i].Reason != want[i] {
			t.Fatalf("findings = %+v, want %v", findings, want)
		}
	}
}

func TestUnsupportedECDSAAndDSAKeysAreGraded(t *testing.T) {
	cases := []struct {
		key    string
		reason catalog.Reason
	}{
		{"ECDSA P-224", catalog.ReasonTLSCertificateKeyOtherEcdsa},
		{"DSA", catalog.ReasonTLSCertificateKeyDsa},
	}
	for _, tc := range cases {
		findings := Certificate(tlsprobe.Observation{Leaf: &tlsprobe.Leaf{KeyAlgorithm: tc.key}})
		if len(findings) != 1 || findings[0].Reason != tc.reason {
			t.Errorf("%s findings = %+v, want %s", tc.key, findings, tc.reason)
		}
	}
	findings := Certificate(tlsprobe.Observation{Leaf: &tlsprobe.Leaf{KeyAlgorithm: "RSA-2048", SignatureAlgorithm: "MD5-RSA"}})
	if len(findings) != 2 || findings[1].Reason != catalog.ReasonTLSCertificateSignatureMD {
		t.Fatalf("MD5 signature findings = %+v", findings)
	}
}
