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
	want := []catalog.Reason{"ssh.hostkeys.no_pq_hostkey_offered", "ssh.hostkeys.rsa_offered"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reasons = %v, want %v", got, want)
	}
}

func TestCertificateHostKeyNamesUseBaseAlgorithm(t *testing.T) {
	cases := []struct {
		offered string
		reason  catalog.Reason
	}{
		{"ssh-ed25519-cert-v01@openssh.com", "ssh.hostkeys.ed25519_offered"},
		{"rsa-sha2-512-cert-v01@openssh.com", "ssh.hostkeys.rsa_offered"},
		{"ecdsa-sha2-nistp256-cert-v01@openssh.com", "ssh.hostkeys.ecdsa_p256_offered"},
		{"ssh-mldsa44-ed25519-cert-v01@openssh.com", "ssh.hostkeys.mldsa_hybrid_offered"},
		{"sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "ssh.hostkeys.ecdsa_p256_offered"},
		{"sk-ssh-ed25519-cert-v01@openssh.com", "ssh.hostkeys.ed25519_offered"},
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
	want := []catalog.Reason{"ssh.kex.mlkem1024_p384_offered"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("reasons = %v, want %v", got, want)
	}
}

func TestNonRSAHostKeyFindingsDoNotClaimRSAObservation(t *testing.T) {
	for _, alg := range []string{"ssh-ed25519", "ecdsa-sha2-nistp256"} {
		for _, finding := range HostKeys(sshprobe.Observation{HostKeysOffered: []string{alg}}) {
			if _, exists := finding.Observed["rsaSizeObserved"]; exists {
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
		{"ML-KEM-768 hybrid", []string{"mlkem768x25519-sha256"}, []catalog.Reason{"ssh.kex.mlkem_hybrid_offered"}},
		{"CNSA ML-KEM-1024 hybrid", []string{"mlkem1024nistp384-sha384"}, []catalog.Reason{"ssh.kex.mlkem1024_p384_offered"}},
		{"sntrup only PQ", []string{"sntrup761x25519-sha512"}, []catalog.Reason{"ssh.kex.sntrup_only_pq_offered"}},
		{"no PQ weak curve", []string{"curve25519-sha256"}, []catalog.Reason{"ssh.kex.no_pq_kex_offered", "ssh.kex.weak_curve_kex_offered"}},
		{"P-384", []string{"ecdh-sha2-nistp384"}, []catalog.Reason{"ssh.kex.no_pq_kex_offered", "ssh.kex.ecdh_p384_offered"}},
		{"P-521", []string{"ecdh-sha2-nistp521"}, []catalog.Reason{"ssh.kex.no_pq_kex_offered", "ssh.kex.ecdh_p521_offered"}},
		{"FFDH 3072", []string{"diffie-hellman-group15-sha512"}, []catalog.Reason{"ssh.kex.no_pq_kex_offered", "ssh.kex.ffdh_3072_or_more_offered"}},
		{"DH group exchange", []string{"diffie-hellman-group-exchange-sha256"}, []catalog.Reason{"ssh.kex.no_pq_kex_offered", "ssh.kex.dh_gex_offered"}},
		{"SHA-1 KEX", []string{"diffie-hellman-group14-sha1"}, []catalog.Reason{"ssh.kex.no_pq_kex_offered", "ssh.kex.weak_kex_offered"}},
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
		{"ML-DSA hybrid", []string{"ssh-mldsa44-ed25519"}, []catalog.Reason{"ssh.hostkeys.mldsa_hybrid_offered"}},
		{"no keys", nil, []catalog.Reason{"ssh.hostkeys.no_pq_hostkey_offered"}},
		{"P-256", []string{"ecdsa-sha2-nistp256"}, []catalog.Reason{"ssh.hostkeys.no_pq_hostkey_offered", "ssh.hostkeys.ecdsa_p256_offered"}},
		{"P-384", []string{"ecdsa-sha2-nistp384"}, []catalog.Reason{"ssh.hostkeys.no_pq_hostkey_offered", "ssh.hostkeys.ecdsa_p384_offered"}},
		{"P-521", []string{"ecdsa-sha2-nistp521"}, []catalog.Reason{"ssh.hostkeys.no_pq_hostkey_offered", "ssh.hostkeys.ecdsa_p521_offered"}},
		{"Ed25519", []string{"ssh-ed25519"}, []catalog.Reason{"ssh.hostkeys.no_pq_hostkey_offered", "ssh.hostkeys.ed25519_offered"}},
		{"RSA SHA2 only", []string{"rsa-sha2-512"}, []catalog.Reason{"ssh.hostkeys.no_pq_hostkey_offered", "ssh.hostkeys.rsa_offered"}},
		{"DSA", []string{"ssh-dss"}, []catalog.Reason{"ssh.hostkeys.no_pq_hostkey_offered", "ssh.hostkeys.dsa_offered"}},
		{"RSA cert only", []string{"rsa-sha2-512-cert-v01@openssh.com"}, []catalog.Reason{"ssh.hostkeys.no_pq_hostkey_offered", "ssh.hostkeys.rsa_offered"}},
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
		want   string
	}{{"SSH-2.0-OpenSSH_10.6p2", "ssh.version.openssh_10_6_or_later"}, {"SSH-2.0-OpenSSH_9.9", "ssh.version.openssh_9_9_to_10_5"}, {"SSH-2.0-OpenSSH_9.8", "ssh.version.openssh_below_9_9"}, {"SSH-2.0-dropbear", "ssh.version.not_openssh_or_hidden"}}
	for _, tc := range cases {
		findings := Version(sshprobe.Observation{Banner: tc.banner})
		if len(findings) != 1 || string(findings[0].Reason) != tc.want {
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
