// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	dkimprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dkim"
	dnsprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dns"
)

func TestZoneRendersRSAEvidenceOnlyForRSAAndChecksDigestLengths(t *testing.T) {
	findings := Zone(dnsprobe.ZoneObservation{
		Apex: "example.org",
		Keys: []dnsprobe.DNSKey{
			{Algorithm: dnsprobe.AlgorithmED25519, Flags: dnsprobe.FlagZone, KeyTag: 10},
			{Algorithm: dnsprobe.AlgorithmRSASHA256, Flags: dnsprobe.FlagZone, KeyTag: 20, RSABits: 3072},
		},
		Delegations: []dnsprobe.DS{
			{DigestType: dnsprobe.DigestSHA256, Digest: make([]byte, 32)},
			{DigestType: dnsprobe.DigestSHA256, Digest: make([]byte, 31)},
			{DigestType: dnsprobe.DigestGOST94, Digest: make([]byte, 32)},
		},
	})
	var nonRSA, rsa bool
	var dsSHA256, dsUnknown, dsGOST bool
	for _, finding := range findings {
		switch finding.Check {
		case catalog.CheckDNSSECKeys:
			algorithm := finding.Observed[string(catalog.EvidenceDNSAlgorithm)]
			_, hasBits := finding.Observed[string(catalog.EvidenceDNSRSABits)]
			if algorithm == uint8(dnsprobe.AlgorithmED25519) {
				nonRSA = true
				if hasBits {
					t.Fatalf("non-RSA row exposed RSA bits: %+v", finding.Observed)
				}
			}
			if algorithm == uint8(dnsprobe.AlgorithmRSASHA256) {
				rsa = true
				if !hasBits || finding.Observed[string(catalog.EvidenceDNSRSABits)] != 3072 {
					t.Fatalf("RSA row lost key size: %+v", finding.Observed)
				}
			}
		case catalog.CheckDNSSECDS:
			switch finding.Reason {
			case catalog.ReasonDS_SHA256:
				dsSHA256 = true
			case catalog.ReasonDS_Unknown:
				dsUnknown = true
			case catalog.ReasonDS_GOST94:
				dsGOST = true
			}
		}
	}
	if !nonRSA || !rsa || !dsSHA256 || !dsUnknown || !dsGOST {
		t.Fatalf("missing classifications: nonRSA=%v rsa=%v sha256=%v unknown=%v gost=%v", nonRSA, rsa, dsSHA256, dsUnknown, dsGOST)
	}
}

func TestDKIMTestingFlagUsesTypedValue(t *testing.T) {
	findings := DKIM(dkimprobe.Observation{Testing: true})
	for _, finding := range findings {
		if finding.Reason == catalog.ReasonDKIMTesting {
			flags, ok := finding.Observed[string(catalog.EvidenceDKIMFlags)].([]string)
			if !ok || len(flags) != 1 || flags[0] != dkimprobe.FlagTesting.String() {
				t.Fatalf("testing flag=%#v", finding.Observed)
			}
			return
		}
	}
	t.Fatal("missing testing row")
}
