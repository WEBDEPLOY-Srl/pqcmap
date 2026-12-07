// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
	dnsprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dns"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type scanDNSDialer struct {
	allow string
	mu    sync.Mutex
	calls []string
}

func (d *scanDNSDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	if address != d.allow {
		return nil, errors.New("unexpected DNS resolver address")
	}
	d.mu.Lock()
	d.calls = append(d.calls, network)
	d.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func TestScanDNSSECApexWalkGradesDNSKEYAndDS(t *testing.T) {
	keyData := []byte{1, 1, 3, byte(dnsprobe.AlgorithmECDSAP256SHA256)}
	keyData = append(keyData, make([]byte, 64)...)
	dsData := make([]byte, 36)
	binary.BigEndian.PutUint16(dsData, 1234)
	dsData[2] = byte(dnsprobe.AlgorithmECDSAP256SHA256)
	dsData[3] = byte(dnsprobe.DigestSHA256)
	resolver, closeResolver := scanFakeDNS(t, func(query []byte, name string, typ dnsprobe.RRType) []byte {
		switch typ {
		case dnsprobe.TypeSOA:
			return scanDNSResponse(query, 0, dnsprobe.TypeSOA, nil, [][]byte{scanRR("example.org", dnsprobe.TypeSOA, scanSOAData())})
		case dnsprobe.TypeDNSKEY:
			return scanDNSResponse(query, 0, dnsprobe.TypeDNSKEY, [][]byte{scanRR("example.org", dnsprobe.TypeDNSKEY, keyData)}, nil)
		case dnsprobe.TypeDS:
			return scanDNSResponse(query, 0, dnsprobe.TypeDS, [][]byte{scanRR("example.org", dnsprobe.TypeDS, dsData)}, nil)
		}
		return scanDNSResponse(query, 0, typ, nil, nil)
	})
	defer closeResolver()
	dialer := &scanDNSDialer{allow: resolver}
	target := targetArg{raw: "dnssec://www.example.org", scheme: catalog.SchemeDNSSEC, name: "www.example.org", address: "www.example.org"}
	out := scanDNSSEC(context.Background(), target, scanOptions{profile: catalog.Pragmatic, timeout: time.Second, resolver: resolver, dnsDialer: dialer})
	if len(out.Errors) != 0 || len(out.Findings) != 2 {
		t.Fatalf("target errors=%+v findings=%+v", out.Errors, out.Findings)
	}
	got := map[catalog.Reason]catalog.Outcome{}
	for _, f := range out.Findings {
		got[f.Reason] = f.Outcome
	}
	if got[catalog.ReasonDNSSECECDSAP256] != catalog.Warn || got[catalog.ReasonDS_SHA256] != catalog.Info {
		t.Fatalf("findings=%v", got)
	}
	if len(dialer.calls) != 3 || dialer.calls[0] != string(dnsprobe.TransportUDP) || dialer.calls[1] != string(dnsprobe.TransportUDP) || dialer.calls[2] != string(dnsprobe.TransportUDP) {
		t.Fatalf("resolver dials=%v", dialer.calls)
	}
}

func TestScanDNSMapsREFUSEDAndSilence(t *testing.T) {
	for _, tc := range []struct {
		name  string
		reply bool
		rcode uint8
		want  codes.ErrorCode
	}{{name: "servfail", reply: true, rcode: uint8(dnsprobe.RCodeServerFailure), want: codes.CodeDNS}, {name: "refused", reply: true, rcode: uint8(dnsprobe.RCodeRefused), want: codes.CodeDNS}, {name: "silence", reply: false, want: codes.CodeTimeout}} {
		t.Run(tc.name, func(t *testing.T) {
			resolver, closeResolver := scanFakeDNS(t, func(q []byte, _ string, typ dnsprobe.RRType) []byte {
				if !tc.reply {
					return nil
				}
				return scanDNSResponse(q, tc.rcode, typ, nil, nil)
			})
			defer closeResolver()
			target := targetArg{raw: "dnssec://example.org", scheme: catalog.SchemeDNSSEC, name: "example.org", address: "example.org"}
			out := scanDNSSEC(context.Background(), target, scanOptions{profile: catalog.Pragmatic, timeout: 25 * time.Millisecond, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
			if len(out.Errors) != 1 || out.Errors[0].Code != tc.want {
				t.Fatalf("errors=%+v", out.Errors)
			}
		})
	}
}

func TestScanDNSSECApexWalkRejectsCDNSOAAndFiltersAnswerOwners(t *testing.T) {
	activeKey := scanDNSKEY(257, dnsprobe.AlgorithmECDSAP256SHA256, make([]byte, 64))
	wrongOwnerKey := scanDNSKEY(257, dnsprobe.AlgorithmECDSAP384SHA384, make([]byte, 96))
	nonZoneKey := scanDNSKEY(uint16(dnsprobe.FlagSEP), dnsprobe.AlgorithmRSASHA256, append([]byte{3, 1, 0, 1}, append([]byte{0x80}, make([]byte, 383)...)...))
	revokedKey := scanDNSKEY(uint16(dnsprobe.FlagZone|dnsprobe.FlagRevoke), dnsprobe.AlgorithmED25519, make([]byte, 32))
	revokedParsed, err := dnsprobe.ParseDNSKEY(revokedKey)
	if err != nil {
		t.Fatal(err)
	}
	activeDS := scanDS(10, dnsprobe.AlgorithmECDSAP256SHA256, dnsprobe.DigestSHA256, 32)
	wrongOwnerDS := scanDS(11, dnsprobe.AlgorithmECDSAP384SHA384, dnsprobe.DigestSHA1, 20)
	var seen []string
	var seenMu sync.Mutex
	resolver, closeResolver := scanFakeDNS(t, func(query []byte, name string, typ dnsprobe.RRType) []byte {
		seenMu.Lock()
		seen = append(seen, name)
		seenMu.Unlock()
		switch typ {
		case dnsprobe.TypeSOA:
			if name == "www.example.org" {
				cname := scanRR(name, dnsprobe.TypeCNAME, scanWireName("cdn.example.net"))
				return scanDNSResponse(query, 0, typ, [][]byte{cname}, [][]byte{scanRR("cdn.example.net", dnsprobe.TypeSOA, scanSOAData())})
			}
			return scanDNSResponse(query, 0, typ, nil, [][]byte{scanRR("example.org", dnsprobe.TypeSOA, scanSOAData())})
		case dnsprobe.TypeDNSKEY:
			return scanDNSResponse(query, 0, typ, [][]byte{scanRR("example.org", typ, activeKey), scanRR("example.org", typ, nonZoneKey), scanRR("example.org", typ, revokedKey), scanRR("cdn.example.net", typ, wrongOwnerKey)}, nil)
		case dnsprobe.TypeDS:
			return scanDNSResponse(query, 0, typ, [][]byte{scanRR("example.org", typ, activeDS), scanRR("cdn.example.net", typ, wrongOwnerDS)}, nil)
		}
		return scanDNSResponse(query, 0, typ, nil, nil)
	})
	target := targetArg{raw: discover.NameTargetID(catalog.SchemeDNSSEC, "www.example.org"), scheme: catalog.SchemeDNSSEC, name: "www.example.org", address: "www.example.org"}
	out := scanDNSSEC(context.Background(), target, scanOptions{profile: catalog.Pragmatic, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
	closeResolver()
	seenMu.Lock()
	queries := append([]string(nil), seen...)
	seenMu.Unlock()
	if len(out.Errors) != 0 || out.Name != "example.org" {
		t.Fatalf("target=%+v", out)
	}
	got := map[catalog.Reason]bool{}
	revokedEvidence := false
	for _, finding := range out.Findings {
		got[finding.Reason] = true
		if tags, ok := finding.Observed[string(catalog.EvidenceDNSRevokedKeyTags)].([]uint16); ok {
			revokedEvidence = len(tags) == 1 && tags[0] == revokedParsed.KeyTag
		}
	}
	if !got[catalog.ReasonDNSSECECDSAP256] || !got[catalog.ReasonDS_SHA256] || got[catalog.ReasonDNSSECECDSAP384] || got[catalog.ReasonDS_SHA1] || got[catalog.ReasonDNSSECRSA3072] || got[catalog.ReasonDNSSECEdDSA] || !revokedEvidence {
		t.Fatalf("findings=%+v", out.Findings)
	}
	for _, q := range queries {
		if q == "cdn.example.net" {
			t.Fatalf("queried unrelated CDN name: %v", queries)
		}
	}
}

func TestScanDNSSECTLDAndRootSOAAreInconclusive(t *testing.T) {
	resolver, closeResolver := scanFakeDNS(t, func(query []byte, name string, typ dnsprobe.RRType) []byte {
		if typ != dnsprobe.TypeSOA {
			t.Fatalf("unexpected data query %s %d", name, typ)
		}
		owner := "org"
		if name == "org" {
			owner = ""
		}
		return scanDNSResponse(query, 0, typ, nil, [][]byte{scanRR(owner, dnsprobe.TypeSOA, scanSOAData())})
	})
	defer closeResolver()
	for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
		target := targetArg{raw: discover.NameTargetID(catalog.SchemeDNSSEC, "www.example.org"), scheme: catalog.SchemeDNSSEC, name: "www.example.org", address: "www.example.org"}
		out := scanDNSSEC(context.Background(), target, scanOptions{profile: profile, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
		if len(out.Errors) != 0 || len(out.Findings) != 1 || out.Findings[0].Reason != catalog.ReasonZoneInconclusive {
			t.Fatalf("profile=%s target=%+v", profile, out)
		}
	}
}

func TestDNSSECRowsReachableFromFakeResolverForBothProfiles(t *testing.T) {
	key := func(alg dnsprobe.Algorithm, payload []byte) []byte {
		return scanDNSKEY(uint16(dnsprobe.FlagZone), alg, payload)
	}
	rsa := func(bits int) []byte {
		modulus := make([]byte, bits/8)
		modulus[0] = 0x80
		public := append([]byte{3, 1, 0, 1}, modulus...)
		return key(dnsprobe.AlgorithmRSASHA256, public)
	}
	ds := func(kind dnsprobe.DigestType, size int) []byte {
		return scanDS(10, dnsprobe.AlgorithmECDSAP256SHA256, kind, size)
	}
	cases := []struct {
		name   string
		keys   [][]byte
		delegs [][]byte
		want   []catalog.Reason
	}{
		{"mldsa44", [][]byte{key(dnsprobe.AlgorithmMLDSA44, []byte{1}), key(dnsprobe.AlgorithmMTLMLDSA44, []byte{2})}, nil, []catalog.Reason{catalog.ReasonDNSSECMLDSA44, catalog.ReasonDNSSECMAY}},
		{"ecdsa-p384", [][]byte{key(dnsprobe.AlgorithmECDSAP384SHA384, make([]byte, 96))}, nil, []catalog.Reason{catalog.ReasonDNSSECECDSAP384, catalog.ReasonDNSSECMAY}},
		{"rsa-3072", [][]byte{rsa(3072)}, nil, []catalog.Reason{catalog.ReasonDNSSECRSA3072}},
		{"rsa-2048", [][]byte{rsa(2048)}, nil, []catalog.Reason{catalog.ReasonDNSSECRSA2048}},
		{"rsa-below-2048", [][]byte{rsa(1024)}, nil, []catalog.Reason{catalog.ReasonDNSSECRSASmall}},
		{"ecdsa-p256", [][]byte{key(dnsprobe.AlgorithmECDSAP256SHA256, make([]byte, 64))}, nil, []catalog.Reason{catalog.ReasonDNSSECECDSAP256}},
		{"eddsa", [][]byte{key(dnsprobe.AlgorithmED25519, make([]byte, 32))}, nil, []catalog.Reason{catalog.ReasonDNSSECEdDSA}},
		{"deprecated", [][]byte{key(dnsprobe.AlgorithmRSAMD5, []byte{3, 1, 0, 1, 0x80, 0, 0}), key(dnsprobe.AlgorithmDSA, []byte{1}), key(dnsprobe.AlgorithmRSASHA1, []byte{1}), key(dnsprobe.AlgorithmDSANSEC3SHA1, []byte{1}), key(dnsprobe.AlgorithmRSASHA1NSEC3SHA1, []byte{1}), key(dnsprobe.AlgorithmECCGOST, []byte{1})}, nil, []catalog.Reason{catalog.ReasonDNSSECOld}},
		{"gost-sm2", [][]byte{key(dnsprobe.AlgorithmSM2SM3, []byte{1}), key(dnsprobe.AlgorithmECCGOST12, []byte{1})}, nil, []catalog.Reason{catalog.ReasonDNSSECGostSM2, catalog.ReasonDNSSECMAY}},
		{"unknown-algorithm", [][]byte{key(dnsprobe.Algorithm(222), []byte{1})}, nil, []catalog.Reason{catalog.ReasonDNSSECUnknown}},
		{"rsa512-iana", [][]byte{scanDNSKEY(uint16(dnsprobe.FlagZone), dnsprobe.AlgorithmRSASHA512, append([]byte{3, 1, 0, 1}, append([]byte{0x80}, make([]byte, 383)...)...))}, nil, []catalog.Reason{catalog.ReasonDNSSECRSA3072, catalog.ReasonDNSSECNotRecommended}},
		{"ds-sha1", nil, [][]byte{ds(dnsprobe.DigestSHA1, 20)}, []catalog.Reason{catalog.ReasonZoneDSWithoutKey, catalog.ReasonDS_SHA1}},
		{"ds-sha256", nil, [][]byte{ds(dnsprobe.DigestSHA256, 32)}, []catalog.Reason{catalog.ReasonZoneDSWithoutKey, catalog.ReasonDS_SHA256}},
		{"ds-sha384", nil, [][]byte{ds(dnsprobe.DigestSHA384, 48)}, []catalog.Reason{catalog.ReasonZoneDSWithoutKey, catalog.ReasonDS_SHA384}},
		{"ds-gost94", nil, [][]byte{ds(dnsprobe.DigestGOST94, 32)}, []catalog.Reason{catalog.ReasonZoneDSWithoutKey, catalog.ReasonDS_GOST94}},
		{"ds-gost-sm3", nil, [][]byte{ds(dnsprobe.DigestGOST12, 32), ds(dnsprobe.DigestSM3, 32)}, []catalog.Reason{catalog.ReasonZoneDSWithoutKey, catalog.ReasonDS_GOSTSM3}},
		{"ds-unknown", nil, [][]byte{ds(dnsprobe.DigestType(255), 32), ds(dnsprobe.DigestSHA256, 31)}, []catalog.Reason{catalog.ReasonZoneDSWithoutKey, catalog.ReasonDS_Unknown}},
		{"ds-missing", [][]byte{key(dnsprobe.AlgorithmED25519, make([]byte, 32))}, nil, []catalog.Reason{catalog.ReasonDS_Missing, catalog.ReasonDNSSECEdDSA}},
		{"unsigned", nil, nil, []catalog.Reason{catalog.ReasonZoneUnsigned}},
	}
	for _, tc := range cases {
		for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
			t.Run(tc.name+"/"+string(profile), func(t *testing.T) {
				resolver, closeResolver := scanFakeDNS(t, func(query []byte, _ string, typ dnsprobe.RRType) []byte {
					switch typ {
					case dnsprobe.TypeSOA:
						return scanDNSResponse(query, 0, typ, nil, [][]byte{scanRR("example.org", dnsprobe.TypeSOA, scanSOAData())})
					case dnsprobe.TypeDNSKEY:
						answers := make([][]byte, 0, len(tc.keys))
						for _, record := range tc.keys {
							answers = append(answers, scanRR("example.org", typ, record))
						}
						return scanDNSResponse(query, 0, typ, answers, nil)
					case dnsprobe.TypeDS:
						answers := make([][]byte, 0, len(tc.delegs))
						for _, record := range tc.delegs {
							answers = append(answers, scanRR("example.org", typ, record))
						}
						return scanDNSResponse(query, 0, typ, answers, nil)
					}
					return scanDNSResponse(query, 0, typ, nil, nil)
				})
				defer closeResolver()
				target := targetArg{raw: discover.NameTargetID(catalog.SchemeDNSSEC, "example.org"), scheme: catalog.SchemeDNSSEC, name: "example.org", address: "example.org"}
				out := scanDNSSEC(context.Background(), target, scanOptions{profile: profile, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
				got := map[catalog.Reason]bool{}
				for _, finding := range out.Findings {
					got[finding.Reason] = true
					spec, ok := catalog.ReasonFor(catalog.ToolDNSSECZone, finding.Reason)
					if !ok || finding.Outcome != spec.Outcomes[profile] {
						t.Errorf("reason=%s profile=%s outcome=%s spec=%+v", finding.Reason, profile, finding.Outcome, spec)
					}
				}
				for _, reason := range tc.want {
					if !got[reason] {
						t.Errorf("missing %s: findings=%+v errors=%+v", reason, out.Findings, out.Errors)
					}
				}
				if len(out.Errors) != 0 {
					t.Fatalf("scan errors=%+v", out.Errors)
				}
			})
		}
	}
}

func TestDNSCheckCandidateDropsSingleLabelAndBuildsSortedZoneSet(t *testing.T) {
	res := discover.Result{DNSZones: []string{"z.example.org", "h" + "ost", "a.example.org"}}
	run := discoveryRun{scanOptions: scanOptions{MaxTargets: 64}}
	registry := map[catalog.Scheme]scannerEntry{catalog.SchemeDNSSEC: {addressKind: addressNameOnly}}
	appendDNSCheckCandidates(&res, run, nil, nil, nil, nil, false, registry)
	var got []string
	for _, candidate := range res.Candidates {
		got = append(got, candidate.ID)
	}
	want := []string{discover.NameTargetID(catalog.SchemeDNSSEC, "a.example.org"), discover.NameTargetID(catalog.SchemeDNSSEC, "z.example.org")}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("DNS candidates=%v want=%v", got, want)
	}
}

func TestDNSSECScanTargetsDeduplicateByResolvedApex(t *testing.T) {
	resolver, closeResolver := scanFakeDNS(t, func(query []byte, _ string, typ dnsprobe.RRType) []byte {
		switch typ {
		case dnsprobe.TypeSOA:
			return scanDNSResponse(query, 0, typ, nil, [][]byte{scanRR("example.org", dnsprobe.TypeSOA, scanSOAData())})
		case dnsprobe.TypeDNSKEY, dnsprobe.TypeDS:
			return scanDNSResponse(query, 0, typ, nil, nil)
		}
		return scanDNSResponse(query, 0, typ, nil, nil)
	})
	defer closeResolver()
	options := scanOptions{profile: catalog.Pragmatic, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}}
	var targets []report.Target
	for _, name := range []string{"www.example.org", "smtp.example.org"} {
		target := targetArg{raw: discover.NameTargetID(catalog.SchemeDNSSEC, name), scheme: catalog.SchemeDNSSEC, name: name, address: name}
		targets = append(targets, scanDNSSEC(context.Background(), target, options))
	}
	got := dedupeDNSSECZoneTargets(targets)
	if len(got) != 1 || got[0].ID != discover.NameTargetID(catalog.SchemeDNSSEC, "example.org") || got[0].Name != "example.org" {
		t.Fatalf("apex targets=%+v", got)
	}
}

func TestScanDNSSECParsesCapsAsParseError(t *testing.T) {
	resolver, closeResolver := scanFakeDNS(t, func(query []byte, _ string, typ dnsprobe.RRType) []byte {
		if typ == dnsprobe.TypeSOA {
			return scanDNSResponse(query, 0, typ, nil, [][]byte{scanRR("example.org", typ, scanSOAData())})
		}
		response := scanDNSResponse(query, 0, typ, nil, nil)
		binary.BigEndian.PutUint16(response[6:], uint16(dnsprobe.MaxRRs+1))
		return response
	})
	defer closeResolver()
	target := targetArg{raw: discover.NameTargetID(catalog.SchemeDNSSEC, "example.org"), scheme: catalog.SchemeDNSSEC, name: "example.org", address: "example.org"}
	out := scanDNSSEC(context.Background(), target, scanOptions{profile: catalog.Pragmatic, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
	if len(out.Errors) != 1 || out.Errors[0].Code != codes.CodeParseError {
		t.Fatalf("cap error=%+v", out.Errors)
	}
}

func TestRunTargetsGivesDNSOneThreeTimeoutBudget(t *testing.T) {
	deadline := make(chan time.Time, 1)
	registry := map[catalog.Scheme]scannerEntry{
		catalog.SchemeDNSSEC: {addressKind: addressNameOnly, fn: func(ctx context.Context, target targetArg, _ scanOptions) report.Target {
			value, ok := ctx.Deadline()
			if !ok {
				t.Error("DNS target context has no deadline")
			} else {
				deadline <- value
			}
			return fakeTarget(target, catalog.ToolDNSSECZone)
		}},
	}
	budget := 60 * time.Millisecond
	target := targetArg{raw: discover.NameTargetID(catalog.SchemeDNSSEC, "example.org"), scheme: catalog.SchemeDNSSEC, name: "example.org", address: "example.org"}
	if _, err := runTargetsWithScanners(context.Background(), []targetArg{target}, scanOptions{timeout: budget, concurrency: 1, MaxTargets: 1}, registry); err != nil {
		t.Fatal(err)
	}
	if remaining := time.Until(<-deadline); remaining < 2*budget || remaining > 3*budget {
		t.Fatalf("DNS context deadline budget=%s, want near %s", remaining, 3*budget)
	}
}

func TestDNSSECZoneSetCapsAfterNormalizationAndSorts(t *testing.T) {
	zones := make([]string, 40)
	for i := range zones {
		zones[i] = fmt.Sprintf("zone%02d.example.org", 39-i)
	}
	res := discover.Result{DNSZones: zones}
	run := discoveryRun{scanOptions: scanOptions{MaxTargets: 64}}
	registry := map[catalog.Scheme]scannerEntry{catalog.SchemeDNSSEC: {addressKind: addressNameOnly}}
	appendDNSCheckCandidates(&res, run, nil, nil, nil, nil, false, registry)
	if len(res.Candidates) != 32 || len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedTruncated {
		t.Fatalf("candidates=%d unchecked=%+v", len(res.Candidates), res.Unchecked)
	}
	for i := 1; i < len(res.Candidates); i++ {
		if res.Candidates[i-1].ID > res.Candidates[i].ID {
			t.Fatalf("zone candidate order is not sorted: %s > %s", res.Candidates[i-1].ID, res.Candidates[i].ID)
		}
	}
}

func TestScanDKIMRowsReachableFromResolverForBothProfiles(t *testing.T) {
	public := func(bits int) string {
		modulus := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
		encoded := x509.MarshalPKCS1PublicKey(&rsa.PublicKey{N: modulus, E: 65537})
		return base64.StdEncoding.EncodeToString(encoded)
	}
	rsa3072, rsa2048, rsa1024 := public(3072), public(2048), public(1024)
	ed25519 := base64.StdEncoding.EncodeToString(make([]byte, 32))
	cases := []struct {
		name     string
		records  []string
		wantTool catalog.ToolID
		want     catalog.Reason
	}{
		{"rsa-3072", []string{"v=DKIM1; k=rsa; p=" + rsa3072}, catalog.ToolDKIMRecord, catalog.ReasonDKIMRSA3072},
		{"rsa-2048", []string{"v=DKIM1; k=rsa; p=" + rsa2048}, catalog.ToolDKIMRecord, catalog.ReasonDKIMRSA2048},
		{"rsa-1024", []string{"v=DKIM1; k=rsa; p=" + rsa1024}, catalog.ToolDKIMRecord, catalog.ReasonDKIMRSASmall},
		{"ed25519", []string{"v=DKIM1; k=ed25519; p=" + ed25519}, catalog.ToolDKIMRecord, catalog.ReasonDKIMEd25519},
		{"unknown-type", []string{"v=DKIM1; k=future; p=YWJj"}, catalog.ToolDKIMRecord, catalog.ReasonDKIMUnknown},
		{"sha1", []string{"v=DKIM1; k=rsa; h=sha1; p=" + rsa3072}, catalog.ToolDKIMRecord, catalog.ReasonDKIMSHA1},
		{"revoked", []string{"v=DKIM1; k=rsa; p="}, catalog.ToolDKIMRecord, catalog.ReasonDKIMRevoked},
		{"testing", []string{"v=DKIM1; k=rsa; t=y; p=" + rsa3072}, catalog.ToolDKIMRecord, catalog.ReasonDKIMTesting},
		{"missing", nil, catalog.ToolDKIMRecord, catalog.ReasonDKIMMissing},
		{"multiple", []string{"v=DKIM1; k=ed25519; p=" + ed25519, "v=DKIM1; k=ed25519; p=" + ed25519}, catalog.ToolDKIMRecord, catalog.ReasonDKIMMultiple},
		{"garbage", []string{"garbage"}, catalog.ToolDKIMRecord, catalog.ReasonDKIMInvalid},
		{"undecodable-known-key", []string{"v=DKIM1; k=ed25519; p=YWJj"}, catalog.ToolDKIMRecord, catalog.ReasonDKIMInvalid},
	}
	for _, tc := range cases {
		for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
			t.Run(tc.name+"/"+string(profile), func(t *testing.T) {
				resolver, closeResolver := scanFakeDNS(t, func(query []byte, name string, typ dnsprobe.RRType) []byte {
					var answers [][]byte
					for _, record := range tc.records {
						answers = append(answers, scanRR(name, dnsprobe.TypeTXT, scanTXTData(record)))
					}
					return scanDNSResponse(query, 0, typ, answers, nil)
				})
				defer closeResolver()
				name := "s1.prod._domainkey.example.org"
				target := targetArg{raw: discover.NameTargetID(catalog.SchemeDKIM, name), scheme: catalog.SchemeDKIM, name: name, address: name}
				out := scanDKIM(context.Background(), target, scanOptions{profile: profile, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
				found := false
				for _, finding := range out.Findings {
					if finding.Reason != tc.want {
						continue
					}
					spec, ok := catalog.ReasonFor(tc.wantTool, tc.want)
					if !ok || finding.Outcome != spec.Outcomes[profile] {
						t.Fatalf("reason %s profile %s outcome=%s spec=%+v", tc.want, profile, finding.Outcome, spec)
					}
					found = true
				}
				if !found {
					t.Fatalf("missing %s: findings=%+v errors=%+v", tc.want, out.Findings, out.Errors)
				}
			})
		}
	}
}

func TestScanDKIMFollowsCNAMEChainInsideAnswersForBothProfiles(t *testing.T) {
	name := "s1._domainkey.example.org"
	alias1 := "s1.provider.example.net"
	alias2 := "s1.edge.example.net"
	record := "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
		t.Run(string(profile), func(t *testing.T) {
			var mu sync.Mutex
			queries := 0
			resolver, closeResolver := scanFakeDNS(t, func(query []byte, queried string, typ dnsprobe.RRType) []byte {
				mu.Lock()
				queries++
				mu.Unlock()
				if typ != dnsprobe.TypeTXT {
					return scanDNSResponse(query, 0, typ, nil, nil)
				}
				answers := [][]byte{
					scanRR(name, dnsprobe.TypeCNAME, scanWireName(alias1)),
					scanRR(alias1, dnsprobe.TypeCNAME, scanWireName(alias2)),
					scanRR(alias2, dnsprobe.TypeTXT, scanTXTData(record)),
				}
				return scanDNSResponse(query, 0, typ, answers, nil)
			})
			target := targetArg{raw: discover.NameTargetID(catalog.SchemeDKIM, name), scheme: catalog.SchemeDKIM, name: name, address: name}
			out := scanDKIM(context.Background(), target, scanOptions{profile: profile, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
			closeResolver()
			mu.Lock()
			queryCount := queries
			mu.Unlock()
			if out.Verdict == catalog.Error || len(out.Errors) != 0 || queryCount != 1 {
				t.Fatalf("CNAME->TXT scan=%+v queries=%d", out, queryCount)
			}
			var keyOutcome catalog.Outcome
			for _, finding := range out.Findings {
				if finding.Reason == catalog.ReasonDKIMEd25519 {
					keyOutcome = finding.Outcome
				}
			}
			spec, _ := catalog.ReasonFor(catalog.ToolDKIMRecord, catalog.ReasonDKIMEd25519)
			if keyOutcome != spec.Outcomes[profile] || hasReason(out.Findings, catalog.ReasonDKIMInvalid) || hasReason(out.Findings, catalog.ReasonDKIMMissing) || hasReason(out.Findings, catalog.ReasonDKIMMultiple) {
				t.Fatalf("CNAME->TXT findings=%+v", out.Findings)
			}
		})
	}
}

func TestScanDKIMCNAMELoopOtherOwnerAndNonINAreInvalid(t *testing.T) {
	name := "s1._domainkey.example.org"
	alias := "s1.provider.example.net"
	cases := []struct {
		name string
		ans  func(string) [][]byte
	}{
		{"loop", func(query string) [][]byte {
			return [][]byte{scanRR(name, dnsprobe.TypeCNAME, scanWireName(alias)), scanRR(alias, dnsprobe.TypeCNAME, scanWireName(name))}
		}},
		{"other-owner", func(string) [][]byte { return [][]byte{scanRR(alias, dnsprobe.TypeTXT, scanTXTData("v=DKIM1; p="))} }},
		{"non-IN", func(string) [][]byte {
			return [][]byte{scanRRClass(name, dnsprobe.TypeTXT, 3, scanTXTData("v=DKIM1; p="))}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resolver, closeResolver := scanFakeDNS(t, func(query []byte, queried string, typ dnsprobe.RRType) []byte {
				return scanDNSResponse(query, 0, typ, tc.ans(queried), nil)
			})
			defer closeResolver()
			target := targetArg{raw: discover.NameTargetID(catalog.SchemeDKIM, name), scheme: catalog.SchemeDKIM, name: name, address: name}
			out := scanDKIM(context.Background(), target, scanOptions{profile: catalog.Pragmatic, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
			if !hasReason(out.Findings, catalog.ReasonDKIMInvalid) || hasReason(out.Findings, catalog.ReasonDKIMMissing) || out.Verdict != catalog.Error {
				t.Fatalf("invalid alias result=%+v", out)
			}
		})
	}
}

func TestScanDKIMQueriesCNAMEAliasOnlyWhenAnswerLacksTargetTXT(t *testing.T) {
	name, alias := "s1._domainkey.example.org", "s1.provider.example.net"
	record := "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(make([]byte, 32))
	var mu sync.Mutex
	var queries []string
	resolver, closeResolver := scanFakeDNS(t, func(query []byte, queried string, typ dnsprobe.RRType) []byte {
		mu.Lock()
		queries = append(queries, queried)
		mu.Unlock()
		if queried == name {
			return scanDNSResponse(query, 0, typ, [][]byte{scanRR(name, dnsprobe.TypeCNAME, scanWireName(alias))}, nil)
		}
		return scanDNSResponse(query, 0, typ, [][]byte{scanRR(alias, dnsprobe.TypeTXT, scanTXTData(record))}, nil)
	})
	target := targetArg{raw: discover.NameTargetID(catalog.SchemeDKIM, name), scheme: catalog.SchemeDKIM, name: name, address: name}
	out := scanDKIM(context.Background(), target, scanOptions{profile: catalog.Pragmatic, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
	closeResolver()
	mu.Lock()
	gotQueries := append([]string(nil), queries...)
	mu.Unlock()
	if len(gotQueries) != 2 || gotQueries[0] != name || gotQueries[1] != alias || !hasReason(out.Findings, catalog.ReasonDKIMEd25519) {
		t.Fatalf("queries=%v result=%+v", gotQueries, out)
	}
}

func TestScanDKIMBrokenCNAMEChainIsInvalidNotMissing(t *testing.T) {
	name, alias := "s1._domainkey.example.org", "s1.provider.example.net"
	var mu sync.Mutex
	var queries []string
	resolver, closeResolver := scanFakeDNS(t, func(query []byte, queried string, typ dnsprobe.RRType) []byte {
		mu.Lock()
		queries = append(queries, queried)
		mu.Unlock()
		if queried == name {
			return scanDNSResponse(query, 0, typ, [][]byte{scanRR(name, dnsprobe.TypeCNAME, scanWireName(alias))}, nil)
		}
		return scanDNSResponse(query, 0, typ, nil, nil)
	})
	target := targetArg{raw: discover.NameTargetID(catalog.SchemeDKIM, name), scheme: catalog.SchemeDKIM, name: name, address: name}
	out := scanDKIM(context.Background(), target, scanOptions{profile: catalog.Pragmatic, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
	closeResolver()
	mu.Lock()
	gotQueries := append([]string(nil), queries...)
	mu.Unlock()
	if len(gotQueries) != 2 || !hasReason(out.Findings, catalog.ReasonDKIMInvalid) || hasReason(out.Findings, catalog.ReasonDKIMMissing) {
		t.Fatalf("broken chain queries=%v result=%+v", gotQueries, out)
	}
}

func TestScanDKIMFailOutranksUnknownTypeError(t *testing.T) {
	name := "s1._domainkey.example.org"
	record := "v=DKIM1; k=future; h=sha1; p=YWJj"
	resolver, closeResolver := scanFakeDNS(t, func(query []byte, queried string, typ dnsprobe.RRType) []byte {
		return scanDNSResponse(query, 0, typ, [][]byte{scanRR(queried, dnsprobe.TypeTXT, scanTXTData(record))}, nil)
	})
	defer closeResolver()
	target := targetArg{raw: discover.NameTargetID(catalog.SchemeDKIM, name), scheme: catalog.SchemeDKIM, name: name, address: name}
	out := scanDKIM(context.Background(), target, scanOptions{profile: catalog.Pragmatic, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
	if !hasReason(out.Findings, catalog.ReasonDKIMUnknown) || !hasReason(out.Findings, catalog.ReasonDKIMSHA1) || out.Verdict != catalog.Fail {
		t.Fatalf("unknown key + SHA-1 verdict=%s findings=%+v", out.Verdict, out.Findings)
	}
}

func TestScanDNSSECDeadFirstResolverMovesBehindWorkingResolver(t *testing.T) {
	dead, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	good, closeGood := scanFakeDNS(t, func(query []byte, _ string, typ dnsprobe.RRType) []byte {
		switch typ {
		case dnsprobe.TypeSOA:
			return scanDNSResponse(query, 0, typ, nil, [][]byte{scanRR("example.org", typ, scanSOAData())})
		case dnsprobe.TypeDNSKEY, dnsprobe.TypeDS:
			return scanDNSResponse(query, 0, typ, nil, nil)
		default:
			return scanDNSResponse(query, 0, typ, nil, nil)
		}
	})
	defer closeGood()
	deadAddr, goodAddr := dead.LocalAddr().String(), good
	queryTimeout := 100 * time.Millisecond
	clients := []dnsprobe.Client{
		{Socket: &scanDNSDialer{allow: deadAddr}, Resolver: deadAddr, Timeout: queryTimeout},
		{Socket: &scanDNSDialer{allow: goodAddr}, Resolver: goodAddr, Timeout: queryTimeout},
	}
	target := targetArg{raw: discover.NameTargetID(catalog.SchemeDNSSEC, "example.org"), scheme: catalog.SchemeDNSSEC, name: "example.org", address: "example.org"}
	ctx, cancel := context.WithTimeout(context.Background(), 3*queryTimeout)
	defer cancel()
	out := scanDNSSEC(ctx, target, scanOptions{profile: catalog.Pragmatic, timeout: queryTimeout, dnsClients: clients, dnsState: newDNSResolverState()})
	if len(out.Errors) != 0 {
		t.Fatalf("DNSSEC scan errors=%+v", out.Errors)
	}
	_ = dead.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	buf := make([]byte, 2048)
	deadQueries := 0
	for {
		_, _, err := dead.ReadFrom(buf)
		if err != nil {
			var networkError net.Error
			if errors.As(err, &networkError) && networkError.Timeout() {
				break
			}
			t.Fatalf("reading dead resolver query: %v", err)
		}
		deadQueries++
	}
	if deadQueries != 1 {
		t.Fatalf("dead resolver queries=%d, want 1", deadQueries)
	}
}

func TestQueryDNSExpiredTargetContextDoesNotDemoteResolver(t *testing.T) {
	resolver := "127.0.0.1:53"
	state := newDNSResolverState()
	state.preferred = resolver
	client := dnsprobe.Client{Socket: &scanDNSDialer{allow: resolver}, Resolver: resolver, Timeout: time.Second}
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Millisecond))
	defer cancel()
	if _, err := queryDNS(ctx, []dnsprobe.Client{client}, state, "example.org", dnsprobe.TypeSOA); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("query error=%v, want context deadline exceeded", err)
	}
	state.mu.Lock()
	preferred, timedOut := state.preferred, state.timedOut[resolver]
	state.mu.Unlock()
	if preferred != resolver || timedOut {
		t.Fatalf("target budget expiry changed resolver state: preferred=%q timedOut=%v", preferred, timedOut)
	}
}

func TestDNSResolverStateConcurrentOrderAndObserve(t *testing.T) {
	state := newDNSResolverState()
	clients := []dnsprobe.Client{{Resolver: "192.0.2.1:53"}, {Resolver: "192.0.2.2:53"}}
	var workers sync.WaitGroup
	for i := 0; i < 64; i++ {
		workers.Add(1)
		go func(i int) {
			defer workers.Done()
			server := clients[i%len(clients)].Resolver
			if i%4 == 0 {
				state.observe(server, context.DeadlineExceeded)
			} else {
				state.observe(server, nil)
			}
			if ordered := state.order(clients); len(ordered) != len(clients) {
				t.Errorf("ordered resolver count=%d, want %d", len(ordered), len(clients))
			}
		}(i)
	}
	workers.Wait()
}

func hasReason(findings []report.Finding, reason catalog.Reason) bool {
	for _, finding := range findings {
		if finding.Reason == reason {
			return true
		}
	}
	return false
}

func scanTXTData(record string) []byte {
	var out []byte
	for len(record) > 0 {
		n := len(record)
		if n > 200 {
			n = 200
		}
		out = append(out, byte(n))
		out = append(out, record[:n]...)
		record = record[n:]
	}
	return out
}

func TestScanDKIMConcatenatesTXTAndNeverReportsPublicKey(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	public := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	encoded := base64.StdEncoding.EncodeToString(public)
	raw := "v=DKIM1; k=rsa; h=sha1:sha256; t=y; p=" + encoded + ";"
	chunkA, chunkB := raw[:15], raw[15:39]
	chunkC := raw[39:]
	txt := append([]byte{byte(len(chunkA))}, chunkA...)
	txt = append(txt, byte(len(chunkB)))
	txt = append(txt, chunkB...)
	txt = append(txt, byte(len(chunkC)))
	txt = append(txt, chunkC...)
	resolver, closeResolver := scanFakeDNS(t, func(query []byte, _ string, typ dnsprobe.RRType) []byte {
		return scanDNSResponse(query, 0, typ, [][]byte{scanRR("mail._domainkey.example.org", dnsprobe.TypeTXT, txt)}, nil)
	})
	defer closeResolver()
	target := targetArg{raw: "dkim://mail._domainkey.example.org", scheme: catalog.SchemeDKIM, name: "mail._domainkey.example.org", address: "mail._domainkey.example.org"}
	out := scanDKIM(context.Background(), target, scanOptions{profile: catalog.Pragmatic, timeout: time.Second, resolver: resolver, dnsDialer: &scanDNSDialer{allow: resolver}})
	got := map[catalog.Reason]bool{}
	for _, finding := range out.Findings {
		got[finding.Reason] = true
	}
	for _, reason := range []catalog.Reason{catalog.ReasonDKIMRSASmall, catalog.ReasonDKIMSHA1, catalog.ReasonDKIMTesting} {
		if !got[reason] {
			t.Errorf("missing finding %s: %+v", reason, out.Findings)
		}
	}
	jsonReport, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(jsonReport), encoded) {
		t.Fatal("public key leaked in target report")
	}
}

func FuzzTXTStrings(f *testing.F) {
	f.Add([]byte{1, 'x'})
	f.Add([]byte{2, 'x'})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > dnsprobe.MaxMessage {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 16, 4<<20, func() { _, err = txtStrings(b) })
		if err != nil && !errors.Is(err, ErrMalformedTXT) && !errors.Is(err, dnsprobe.ErrCapExceeded) {
			t.Fatalf("untyped TXT parser error: %T %v", err, err)
		}
	})
}

type scanDNSHandler func([]byte, string, dnsprobe.RRType) []byte

func scanFakeDNS(t *testing.T, handler scanDNSHandler) (string, func()) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		buffer := make([]byte, 2048)
		for {
			n, addr, e := pc.ReadFrom(buffer)
			if e != nil {
				return
			}
			query := append([]byte(nil), buffer[:n]...)
			name, typ := scanQuestion(query)
			reply := handler(query, name, typ)
			if reply != nil {
				_, _ = pc.WriteTo(reply, addr)
			}
		}
	}()
	return pc.LocalAddr().String(), func() { _ = pc.Close(); <-done }
}
func scanQuestion(q []byte) (string, dnsprobe.RRType) {
	p := 12
	labels := []string{}
	for p < len(q) {
		n := int(q[p])
		p++
		if n == 0 {
			break
		}
		if p+n > len(q) {
			return "", 0
		}
		labels = append(labels, string(q[p:p+n]))
		p += n
	}
	if p+2 > len(q) {
		return "", 0
	}
	return strings.Join(labels, "."), dnsprobe.RRType(binary.BigEndian.Uint16(q[p:]))
}
func scanDNSResponse(q []byte, rcode uint8, typ dnsprobe.RRType, answers, authority [][]byte) []byte {
	questionEnd := 12
	for questionEnd < len(q) {
		n := int(q[questionEnd])
		questionEnd++
		if n == 0 {
			break
		}
		questionEnd += n
	}
	questionEnd += 4
	r := append([]byte(nil), q[:questionEnd]...)
	flags := uint16(0x8180) | uint16(rcode)
	binary.BigEndian.PutUint16(r[2:], flags)
	binary.BigEndian.PutUint16(r[6:], uint16(len(answers)))
	binary.BigEndian.PutUint16(r[8:], uint16(len(authority)))
	binary.BigEndian.PutUint16(r[10:], 0)
	for _, rr := range answers {
		r = append(r, rr...)
	}
	for _, rr := range authority {
		r = append(r, rr...)
	}
	return r
}
func scanRR(name string, typ dnsprobe.RRType, data []byte) []byte {
	return scanRRClass(name, typ, 1, data)
}

func scanRRClass(name string, typ dnsprobe.RRType, class uint16, data []byte) []byte {
	rr := scanWireName(name)
	rr = binary.BigEndian.AppendUint16(rr, uint16(typ))
	rr = binary.BigEndian.AppendUint16(rr, class)
	rr = binary.BigEndian.AppendUint32(rr, 0)
	rr = binary.BigEndian.AppendUint16(rr, uint16(len(data)))
	return append(rr, data...)
}
func scanWireName(name string) []byte {
	if name == "" {
		return []byte{0}
	}
	var out []byte
	for _, label := range strings.Split(name, ".") {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	return append(out, 0)
}
func scanSOAData() []byte {
	out := append(scanWireName("ns.example.org"), scanWireName("hostmaster.example.org")...)
	for _, value := range []uint32{1, 3600, 600, 86400, 300} {
		out = binary.BigEndian.AppendUint32(out, value)
	}
	return out
}

func scanDNSKEY(flags uint16, algorithm dnsprobe.Algorithm, public []byte) []byte {
	data := make([]byte, 4, 4+len(public))
	binary.BigEndian.PutUint16(data, flags)
	data[2], data[3] = 3, byte(algorithm)
	return append(data, public...)
}

func scanDS(tag uint16, algorithm dnsprobe.Algorithm, digestType dnsprobe.DigestType, digestLen int) []byte {
	data := make([]byte, 4+digestLen)
	binary.BigEndian.PutUint16(data, tag)
	data[2], data[3] = byte(algorithm), byte(digestType)
	return data
}
