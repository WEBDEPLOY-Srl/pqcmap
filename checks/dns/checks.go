// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	dkimprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dkim"
	dnsprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dns"
	"sort"
)

func finding(check catalog.CheckID, reason catalog.Reason, observed map[string]any) catalog.Finding {
	return catalog.Finding{Check: check, Reason: reason, Observed: observed}
}
func Only(check catalog.CheckID, findings []catalog.Finding) []catalog.Finding {
	out := make([]catalog.Finding, 0, len(findings))
	for _, f := range findings {
		if f.Check == check {
			out = append(out, f)
		}
	}
	return out
}

func Zone(o dnsprobe.ZoneObservation) []catalog.Finding {
	if o.Inconclusive {
		return []catalog.Finding{finding(catalog.CheckDNSSECZone, catalog.ReasonZoneInconclusive, map[string]any{string(catalog.EvidenceDNSInconclusive): true})}
	}
	out := []catalog.Finding{}
	if len(o.Keys) == 0 {
		if len(o.Delegations) > 0 {
			out = append(out, finding(catalog.CheckDNSSECZone, catalog.ReasonZoneDSWithoutKey, map[string]any{string(catalog.EvidenceDNSApex): o.Apex}))
		} else {
			out = append(out, finding(catalog.CheckDNSSECZone, catalog.ReasonZoneUnsigned, map[string]any{string(catalog.EvidenceDNSApex): o.Apex}))
		}
	}
	groups := map[dnsprobe.Algorithm][]dnsprobe.DNSKey{}
	for _, k := range o.Keys {
		groups[k.Algorithm] = append(groups[k.Algorithm], k)
	}
	algorithms := make([]int, 0, len(groups))
	for alg := range groups {
		algorithms = append(algorithms, int(alg))
	}
	sort.Ints(algorithms)
	for _, rawAlgorithm := range algorithms {
		alg := dnsprobe.Algorithm(rawAlgorithm)
		keys := groups[alg]
		minBits := 0
		flags := []uint16{}
		tags := []uint16{}
		for _, k := range keys {
			if k.RSABits > 0 && (minBits == 0 || k.RSABits < minBits) {
				minBits = k.RSABits
			}
			flags = append(flags, uint16(k.Flags))
			tags = append(tags, k.KeyTag)
		}
		sort.Slice(flags, func(i, j int) bool { return flags[i] < flags[j] })
		sort.Slice(tags, func(i, j int) bool { return tags[i] < tags[j] })
		observed := map[string]any{string(catalog.EvidenceDNSAlgorithm): uint8(alg), string(catalog.EvidenceDNSFlags): flags, string(catalog.EvidenceDNSKeyTags): tags}
		if alg == dnsprobe.AlgorithmRSASHA256 || alg == dnsprobe.AlgorithmRSASHA512 {
			observed[string(catalog.EvidenceDNSRSABits)] = minBits
		}
		out = append(out, finding(catalog.CheckDNSSECKeys, algorithmReason(alg, minBits), observed))
		if alg == dnsprobe.AlgorithmRSASHA512 {
			out = append(out, finding(catalog.CheckDNSSECKeys, catalog.ReasonDNSSECNotRecommended, map[string]any{string(catalog.EvidenceDNSAlgorithm): uint8(alg), string(catalog.EvidenceDNSKeyTags): tags}))
		}
		if ianaMay(alg) {
			out = append(out, finding(catalog.CheckDNSSECKeys, catalog.ReasonDNSSECMAY, map[string]any{string(catalog.EvidenceDNSAlgorithm): uint8(alg), string(catalog.EvidenceDNSKeyTags): tags}))
		}
	}
	if len(o.Delegations) == 0 && len(o.Keys) > 0 {
		out = append(out, finding(catalog.CheckDNSSECDS, catalog.ReasonDS_Missing, map[string]any{string(catalog.EvidenceDNSApex): o.Apex}))
	}
	delegations := append([]dnsprobe.DS(nil), o.Delegations...)
	sort.Slice(delegations, func(i, j int) bool {
		if delegations[i].DigestType == delegations[j].DigestType {
			return delegations[i].KeyTag < delegations[j].KeyTag
		}
		return delegations[i].DigestType < delegations[j].DigestType
	})
	for _, d := range delegations {
		out = append(out, finding(catalog.CheckDNSSECDS, digestReason(d), map[string]any{string(catalog.EvidenceDNSDigestType): uint8(d.DigestType), string(catalog.EvidenceDNSKeyTag): d.KeyTag}))
	}
	if len(o.RevokedKeyTags) > 0 {
		tags := append([]uint16(nil), o.RevokedKeyTags...)
		sort.Slice(tags, func(i, j int) bool { return tags[i] < tags[j] })
		if len(out) == 0 {
			out = append(out, finding(catalog.CheckDNSSECZone, catalog.ReasonZoneUnsigned, map[string]any{string(catalog.EvidenceDNSApex): o.Apex}))
		}
		out[0].Observed[string(catalog.EvidenceDNSRevokedKeyTags)] = tags
	}
	return out
}
func algorithmReason(a dnsprobe.Algorithm, bits int) catalog.Reason {
	switch a {
	case dnsprobe.AlgorithmMLDSA44, dnsprobe.AlgorithmMTLMLDSA44:
		return catalog.ReasonDNSSECMLDSA44
	case dnsprobe.AlgorithmECDSAP384SHA384:
		return catalog.ReasonDNSSECECDSAP384
	case dnsprobe.AlgorithmRSASHA256, dnsprobe.AlgorithmRSASHA512:
		if bits >= 3072 {
			return catalog.ReasonDNSSECRSA3072
		}
		if bits >= 2048 {
			return catalog.ReasonDNSSECRSA2048
		}
		return catalog.ReasonDNSSECRSASmall
	case dnsprobe.AlgorithmECDSAP256SHA256:
		return catalog.ReasonDNSSECECDSAP256
	case dnsprobe.AlgorithmED25519, dnsprobe.AlgorithmED448:
		return catalog.ReasonDNSSECEdDSA
	case dnsprobe.AlgorithmRSAMD5, dnsprobe.AlgorithmDSA, dnsprobe.AlgorithmRSASHA1, dnsprobe.AlgorithmDSANSEC3SHA1, dnsprobe.AlgorithmRSASHA1NSEC3SHA1, dnsprobe.AlgorithmECCGOST:
		return catalog.ReasonDNSSECOld
	case dnsprobe.AlgorithmSM2SM3, dnsprobe.AlgorithmECCGOST12:
		return catalog.ReasonDNSSECGostSM2
	default:
		return catalog.ReasonDNSSECUnknown
	}
}
func ianaMay(a dnsprobe.Algorithm) bool {
	return a == dnsprobe.AlgorithmECDSAP384SHA384 || a == dnsprobe.AlgorithmED448 || a == dnsprobe.AlgorithmSM2SM3 || a == dnsprobe.AlgorithmMLDSA44 || a == dnsprobe.AlgorithmMTLMLDSA44 || a == dnsprobe.AlgorithmECCGOST12
}
func digestReason(ds dnsprobe.DS) catalog.Reason {
	want := map[dnsprobe.DigestType]int{dnsprobe.DigestSHA1: 20, dnsprobe.DigestSHA256: 32, dnsprobe.DigestGOST94: 32, dnsprobe.DigestSHA384: 48, dnsprobe.DigestGOST12: 32, dnsprobe.DigestSM3: 32}
	if n, ok := want[ds.DigestType]; !ok || len(ds.Digest) != n {
		return catalog.ReasonDS_Unknown
	}
	switch ds.DigestType {
	case dnsprobe.DigestSHA1:
		return catalog.ReasonDS_SHA1
	case dnsprobe.DigestSHA256:
		return catalog.ReasonDS_SHA256
	case dnsprobe.DigestSHA384:
		return catalog.ReasonDS_SHA384
	case dnsprobe.DigestGOST94:
		return catalog.ReasonDS_GOST94
	case dnsprobe.DigestGOST12, dnsprobe.DigestSM3:
		return catalog.ReasonDS_GOSTSM3
	default:
		return catalog.ReasonDS_Unknown
	}
}
func DKIM(o dkimprobe.Observation) []catalog.Finding {
	out := []catalog.Finding{}
	if o.Invalid {
		out = append(out, finding(catalog.CheckDKIMRecord, catalog.ReasonDKIMInvalid, map[string]any{string(catalog.EvidenceDKIMInvalid): true}))
	}
	if o.Records == 0 && !o.Invalid {
		out = append(out, finding(catalog.CheckDKIMRecord, catalog.ReasonDKIMMissing, map[string]any{string(catalog.EvidenceDKIMRecordCount): 0}))
	}
	if o.Records > 1 {
		out = append(out, finding(catalog.CheckDKIMRecord, catalog.ReasonDKIMMultiple, map[string]any{string(catalog.EvidenceDKIMRecordCount): o.Records}))
	}
	if o.SHA1 {
		out = append(out, finding(catalog.CheckDKIMRecord, catalog.ReasonDKIMSHA1, map[string]any{string(catalog.EvidenceDKIMHashAlgorithms): []string{dkimprobe.HashSHA1.String()}}))
	}
	if o.Revoked {
		out = append(out, finding(catalog.CheckDKIMRecord, catalog.ReasonDKIMRevoked, map[string]any{string(catalog.EvidenceDKIMRevoked): true}))
	}
	if o.Testing {
		out = append(out, finding(catalog.CheckDKIMRecord, catalog.ReasonDKIMTesting, map[string]any{string(catalog.EvidenceDKIMFlags): []string{dkimprobe.FlagTesting.String()}}))
	}
	for _, k := range o.Keys {
		var r catalog.Reason
		if k.Type == dkimprobe.KeyEd25519 {
			r = catalog.ReasonDKIMEd25519
		} else if k.Type != dkimprobe.KeyRSA {
			r = catalog.ReasonDKIMUnknown
		} else if k.RSABits >= 3072 {
			r = catalog.ReasonDKIMRSA3072
		} else if k.RSABits >= 2048 {
			r = catalog.ReasonDKIMRSA2048
		} else {
			r = catalog.ReasonDKIMRSASmall
		}
		observed := map[string]any{string(catalog.EvidenceDKIMEncoding): k.Encoding.String()}
		if k.Type == dkimprobe.KeyRSA {
			observed[string(catalog.EvidenceDKIMRSABits)] = k.RSABits
		}
		out = append(out, finding(catalog.CheckDKIMKey, r, observed))
	}
	return out
}
