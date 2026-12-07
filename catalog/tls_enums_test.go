// SPDX-License-Identifier: Apache-2.0

package catalog

import "testing"

func TestTLSGroupAliasTable(t *testing.T) {
	cases := map[string]Group{
		"X25519MLKEM768":       GroupX25519MLKEM768,
		"x25519mlkem768":       GroupX25519MLKEM768,
		"SecP256r1MLKEM768":    GroupSecP256r1MLKEM768,
		"secp384r1mlkem1024":   GroupSecP384r1MLKEM1024,
		"mlkem1024":            GroupMLKEM1024,
		"SecP256r1MLKEM512":    GroupSecP256r1MLKEM512,
		"X448MLKEM1024":        GroupX448MLKEM1024,
		"MLKEM512X25519":       GroupMLKEM512X25519,
		"curveSM2":             GroupCurveSM2,
		"curveSM2MLKEM768":     GroupCurveSM2MLKEM768,
		"MLKEM512":             GroupMLKEM512,
		"MLKEM768":             GroupMLKEM768,
		"X25519":               GroupX25519,
		"X448":                 GroupX448,
		"ffdhe2048":            GroupFFDHE2048,
		"FFDHE-2048":           GroupFFDHE2048,
		"ffdhe3072":            GroupFFDHE3072,
		"ffdhe4096":            GroupFFDHE4096,
		"ffdhe6144":            GroupFFDHE6144,
		"ffdhe8192":            GroupFFDHE8192,
		"prime256v1":           GroupP256,
		"secp256r1":            GroupP256,
		"p-256":                GroupP256,
		"secp384r1":            GroupP384,
		"p-384":                GroupP384,
		"secp521r1":            GroupP521,
		"p-521":                GroupP521,
		"brainpoolP256r1tls13": GroupBrainpoolP256TLS13,
		"brainpoolP384r1tls13": GroupBrainpoolP384TLS13,
		"brainpoolP512r1tls13": GroupBrainpoolP512TLS13,
	}
	for raw, want := range cases {
		got, err := ParseGroup(raw)
		if err != nil || got != want {
			t.Errorf("ParseGroup(%q)=%q, %v; want %q", raw, got, err, want)
		}
	}
	if _, err := ParseGroup("unknown-group"); err == nil {
		t.Fatal("unknown group accepted")
	}
}

func TestTLSVersionParser(t *testing.T) {
	for raw, want := range map[string]TLSVersion{"TLSv1": VersionTLS10, "TLSv1.0": VersionTLS10, "TLSv1.1": VersionTLS11, "tlsv1.2": VersionTLS12, "tlsv1.3": VersionTLS13} {
		got, err := ParseTLSVersion(raw)
		if err != nil || got != want {
			t.Errorf("ParseTLSVersion(%q)=%q, %v; want %q", raw, got, err, want)
		}
	}
	if _, err := ParseTLSVersion("SSLv3"); err == nil {
		t.Fatal("unrecognized protocol accepted")
	}
}
