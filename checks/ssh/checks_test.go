// SPDX-License-Identifier: Apache-2.0
package ssh

import (
	"reflect"
	"sort"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/sshprobe"
)

func reasons(findings []catalog.Finding) []catalog.Reason {
	result := make([]catalog.Reason, len(findings))
	for i, finding := range findings {
		result[i] = finding.Reason
	}
	return result
}

func TestRSASHA2OnlyHostKeyOffersRSAReason(t *testing.T) {
	got := reasons(HostKeys(sshprobe.Observation{HostKeysOffered: []string{"rsa-sha2-512"}}))
	want := []catalog.Reason{catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysRSAOffered}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reasons = %v, want %v", got, want)
	}
}

func TestCertificateHostKeyNamesUseBaseAlgorithm(t *testing.T) {
	cases := []struct {
		offered string
		reason  catalog.Reason
	}{
		{"ssh-ed25519-cert-v01@openssh.com", catalog.ReasonSSHHostkeysEd25519Offered},
		{"rsa-sha2-512-cert-v01@openssh.com", catalog.ReasonSSHHostkeysRSAOffered},
		{"ecdsa-sha2-nistp256-cert-v01@openssh.com", catalog.ReasonSSHHostkeysEcdsaP256Offered},
		{"ssh-mldsa44-ed25519-cert-v01@openssh.com", catalog.ReasonSSHHostkeysMLDSAHybridOffered},
		{"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", catalog.ReasonSSHHostkeysEcdsaP256Offered},
		{"sk-ssh-ed25519-cert-v01@openssh.com", catalog.ReasonSSHHostkeysEd25519Offered},
	}
	for _, tc := range cases {
		t.Run(tc.offered, func(t *testing.T) {
			got := reasons(HostKeys(sshprobe.Observation{HostKeysOffered: []string{tc.offered}}))
			if !containsReason(got, tc.reason) {
				t.Fatalf("reasons = %v, missing %s", got, tc.reason)
			}
		})
	}
}

func TestCNSAHybridSSHAlgorithmIsRecognized(t *testing.T) {
	got := reasons(KEX(sshprobe.Observation{KEXOffered: []string{"mlkem1024nistp384-sha384"}}))
	want := []catalog.Reason{catalog.ReasonSSHKEXMlkem1024P384Offered}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reasons = %v, want %v", got, want)
	}
}

func TestNonRSAHostKeyFindingsDoNotClaimRSAObservation(t *testing.T) {
	for _, alg := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256"} {
		for _, finding := range HostKeys(sshprobe.Observation{HostKeysOffered: []string{alg}}) {
			if _, exists := finding.Observed[string(catalog.EvidenceRSASizeObserved)]; exists {
				t.Errorf("%s finding carries RSA observation: %v", alg, finding.Observed)
			}
		}
	}
}

func TestKEXExactReasonSets(t *testing.T) {
	cases := []struct {
		name    string
		offered []string
		want    []catalog.Reason
	}{
		{"ML-KEM-768 hybrid", []string{"mlkem768x25519-sha256"}, []catalog.Reason{catalog.ReasonSSHKEXMlkemHybridOffered}},
		{"CNSA ML-KEM-1024 hybrid", []string{"mlkem1024nistp384-sha384"}, []catalog.Reason{catalog.ReasonSSHKEXMlkem1024P384Offered}},
		{"sntrup only PQ", []string{"sntrup761x25519-sha512"}, []catalog.Reason{catalog.ReasonSSHKEXSntrupOnlyPQOffered}},
		{"no PQ weak curve", []string{"curve25519-sha256"}, []catalog.Reason{catalog.ReasonSSHKEXNoPQKEXOffered, catalog.ReasonSSHKEXWeakCurveKEXOffered}},
		{"P-384", []string{"ecdh-sha2-nistp384"}, []catalog.Reason{catalog.ReasonSSHKEXNoPQKEXOffered, catalog.ReasonSSHKEXECDHP384Offered}},
		{"P-521", []string{"ecdh-sha2-nistp521"}, []catalog.Reason{catalog.ReasonSSHKEXNoPQKEXOffered, catalog.ReasonSSHKEXECDHP521Offered}},
		{"FFDH 3072", []string{"diffie-hellman-group15-sha512"}, []catalog.Reason{catalog.ReasonSSHKEXNoPQKEXOffered, catalog.ReasonSSHKEXFFDH3072OrMoreOffered}},
		{"DH group exchange", []string{"diffie-hellman-group-exchange-sha256"}, []catalog.Reason{catalog.ReasonSSHKEXNoPQKEXOffered, catalog.ReasonSSHKEXDHGexOffered}},
		{"SHA-1 KEX", []string{"diffie-hellman-group14-sha1"}, []catalog.Reason{catalog.ReasonSSHKEXNoPQKEXOffered, catalog.ReasonSSHKEXWeakKEXOffered}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := reasons(KEX(sshprobe.Observation{KEXOffered: tc.offered}))
			if !reflect.DeepEqual(sorted(got), sorted(tc.want)) {
				t.Fatalf("reasons = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestHostKeysExactReasonSets(t *testing.T) {
	cases := []struct {
		name    string
		offered []string
		want    []catalog.Reason
	}{
		{"ML-DSA hybrid", []string{"ssh-mldsa44-ed25519"}, []catalog.Reason{catalog.ReasonSSHHostkeysMLDSAHybridOffered}},
		{"no keys", nil, []catalog.Reason{catalog.ReasonSSHHostkeysNoPQHostkeyOffered}},
		{"P-256", []string{"ecdsa-sha2-nistp256"}, []catalog.Reason{catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysEcdsaP256Offered}},
		{"P-384", []string{"ecdsa-sha2-nistp384"}, []catalog.Reason{catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysEcdsaP384Offered}},
		{"P-521", []string{"ecdsa-sha2-nistp521"}, []catalog.Reason{catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysEcdsaP521Offered}},
		{"Ed25519", []string{"ssh-ed25519"}, []catalog.Reason{catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysEd25519Offered}},
		{"RSA SHA2 only", []string{"rsa-sha2-512"}, []catalog.Reason{catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysRSAOffered}},
		{"DSA", []string{"ssh-dss"}, []catalog.Reason{catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysDsaOffered}},
		{"RSA cert only", []string{"rsa-sha2-512-cert-v01@openssh.com"}, []catalog.Reason{catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysRSAOffered}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := reasons(HostKeys(sshprobe.Observation{HostKeysOffered: tc.offered}))
			if !reflect.DeepEqual(sorted(got), sorted(tc.want)) {
				t.Fatalf("reasons = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestVersionExactReasonSets(t *testing.T) {
	cases := []struct {
		banner string
		want   catalog.Reason
	}{{"SSH-2.0-OpenSSH_10.6p2", catalog.ReasonSSHVersionOpenSSH106OrLater}, {"SSH-2.0-OpenSSH_9.9", catalog.ReasonSSHVersionOpenSSH99To105}, {"SSH-2.0-OpenSSH_9.8", catalog.ReasonSSHVersionOpenSSHBelow99}, {"SSH-2.0-dropbear", catalog.ReasonSSHVersionNotOpenSSHOrHidden}}
	for _, tc := range cases {
		findings := Version(sshprobe.Observation{Banner: tc.banner})
		if len(findings) != 1 || findings[0].Reason != tc.want {
			t.Errorf("%s reasons = %v, want %s", tc.banner, reasons(findings), tc.want)
		}
	}
}

func sorted(in []catalog.Reason) []catalog.Reason {
	out := append([]catalog.Reason(nil), in...)
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func containsReason(reasons []catalog.Reason, want catalog.Reason) bool {
	for _, got := range reasons {
		if got == want {
			return true
		}
	}
	return false
}
