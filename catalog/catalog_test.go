// SPDX-License-Identifier: Apache-2.0
package catalog_test

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	_ "github.com/WEBDEPLOY-Srl/pqcmap/checks"
	caddychecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/caddy"
	dnschecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/dns"
	gnupgchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/gnupg"
	quicchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/quic"
	sshchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/ssh"
	sshdchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/sshdconfig"
	starttlschecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/starttls"
	tlschecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/tls"
	tlsconfchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/tlsconf"
	wireguardchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/wireguard"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/caddyfile"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/gnupg"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/sshdconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/wireguard"
	dkimprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dkim"
	dnsprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dns"
	quicprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/quic"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/starttls"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
)

func TestEveryDeclaredReasonIsEmitted(t *testing.T) {
	got := map[catalog.Reason]bool{}
	group := func(selected string, hybrids, classical, rejected, inconclusive []string) {
		o := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: selected}, HybridAccepted: hybrids, ClassicalAccepted: classical, Rejected: rejected}
		for _, s := range inconclusive {
			o.Inconclusive = append(o.Inconclusive, tlsprobe.Probe{Offered: s, Result: tlsprobe.Inconclusive, ErrorCode: codes.CodeTimeout})
		}
		for _, f := range tlschecks.Groups(o) {
			got[f.Reason] = true
		}
	}
	group("MLKEM1024", nil, nil, nil, nil)
	group("X25519MLKEM768", nil, nil, nil, nil)
	group("X25519", []string{"X25519MLKEM768"}, nil, nil, nil)
	group("X25519", nil, []string{"X25519"}, []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"}, nil)
	group("X25519MLKEM768", nil, []string{"X25519", "P-256", "P-384", "P-521"}, nil, nil)
	group("X25519MLKEM768", nil, nil, []string{"X25519", "P-256", "P-384", "P-521"}, nil)
	group("X25519MLKEM768", nil, nil, nil, []string{"MLKEM1024"})
	for _, outcome := range []starttls.OfferOutcome{starttls.OfferYes, starttls.OfferNo, starttls.OfferInconclusive} {
		for _, finding := range starttlschecks.Offered(starttls.Observation{Outcome: outcome}) {
			got[finding.Reason] = true
		}
	}
	for _, observation := range []quicprobe.Observation{
		{Transport: quicprobe.TransportObservation{Result: quicprobe.TransportV1Accepted}},
		{Transport: quicprobe.TransportObservation{Result: quicprobe.TransportV1Accepted, RetryRequired: true}},
		{Transport: quicprobe.TransportObservation{Result: quicprobe.TransportVersionNegotiation}},
		{Transport: quicprobe.TransportObservation{Result: quicprobe.TransportInconclusive}},
	} {
		for _, finding := range quicchecks.Transport(observation) {
			got[finding.Reason] = true
		}
	}
	for _, version := range []tlsprobe.TLSVersion{tlsprobe.TLSVersion13, tlsprobe.TLSVersion12} {
		for _, res := range []tlsprobe.Result{tlsprobe.Accepted, tlsprobe.Rejected, tlsprobe.Inconclusive} {
			o := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: version}, TLS12: &tlsprobe.Probe{Result: res, ErrorCode: codes.CodeTimeout}}
			for _, f := range tlschecks.Versions(o) {
				got[f.Reason] = true
			}
		}
	}
	for _, k := range []string{"ML-DSA-87", "ML-DSA-65", "RSA-4096", "ECDSA P-384", "ECDSA P-521", "ECDSA P-256", "ECDSA P-224", "Ed25519", "DSA", "RSA-2048", "RSA-1024"} {
		o := tlsprobe.Observation{Leaf: &tlsprobe.Leaf{KeyAlgorithm: k}}
		for _, f := range tlschecks.Certificate(o) {
			got[f.Reason] = true
		}
	}
	sha1 := tlsprobe.Observation{Leaf: &tlsprobe.Leaf{KeyAlgorithm: "RSA-3072", SignatureAlgorithm: "SHA1-RSA"}}
	for _, f := range tlschecks.Certificate(sha1) {
		got[f.Reason] = true
	}
	md5 := tlsprobe.Observation{Leaf: &tlsprobe.Leaf{KeyAlgorithm: "RSA-3072", SignatureAlgorithm: "MD5-RSA"}}
	for _, f := range tlschecks.Certificate(md5) {
		got[f.Reason] = true
	}
	chain := tlsprobe.Observation{Leaf: &tlsprobe.Leaf{KeyAlgorithm: "RSA-4096"}, ChainKeyAlgorithms: []string{"RSA-2048"}}
	for _, f := range tlschecks.Certificate(chain) {
		got[f.Reason] = true
	}
	kexCases := [][]string{
		{"mlkem768x25519-sha256"}, {"mlkem1024nistp384-sha384"}, {"sntrup761x25519-sha512"},
		{"curve25519-sha256"}, {"ecdh-sha2-nistp384"}, {"ecdh-sha2-nistp521"},
		{"diffie-hellman-group15-sha512"}, {"diffie-hellman-group-exchange-sha256"},
		{"diffie-hellman-group14-sha1"}, {"diffie-hellman-group14-sha256"},
	}
	for _, algs := range kexCases {
		for _, f := range sshchecks.KEX(sshprobe.Observation{KEXOffered: algs}) {
			got[f.Reason] = true
		}
	}
	for _, algs := range [][]string{{"ssh-mldsa44-ed25519"}, {"ecdsa-sha2-nistp256"}, {"ecdsa-sha2-nistp384"}, {"ecdsa-sha2-nistp521"}, {"ssh-ed25519"}, {"ssh-rsa"}, {"rsa-sha2-512"}, {"ssh-dss"}, {}} {
		for _, f := range sshchecks.HostKeys(sshprobe.Observation{HostKeysOffered: algs}) {
			got[f.Reason] = true
		}
	}
	for _, banner := range []string{"SSH-2.0-OpenSSH_10.6p2", "SSH-2.0-OpenSSH_9.9", "SSH-2.0-OpenSSH_9.8", "SSH-2.0-Other"} {
		for _, f := range sshchecks.Version(sshprobe.Observation{Banner: banner}) {
			got[f.Reason] = true
		}
	}
	for _, f := range localCheckFindings() {
		got[f.Reason] = true
	}
	for _, f := range sshClientCheckFindings() {
		got[f.Reason] = true
	}
	for _, obs := range []dnsprobe.ZoneObservation{
		{Keys: []dnsprobe.DNSKey{{Algorithm: dnsprobe.AlgorithmMLDSA44}, {Algorithm: dnsprobe.AlgorithmMTLMLDSA44}, {Algorithm: dnsprobe.AlgorithmECDSAP384SHA384}, {Algorithm: dnsprobe.AlgorithmRSASHA256, RSABits: 4096}, {Algorithm: dnsprobe.AlgorithmRSASHA256, RSABits: 2048}, {Algorithm: dnsprobe.AlgorithmRSASHA256, RSABits: 1024}, {Algorithm: dnsprobe.AlgorithmECDSAP256SHA256}, {Algorithm: dnsprobe.AlgorithmED25519}, {Algorithm: dnsprobe.AlgorithmRSAMD5}, {Algorithm: dnsprobe.AlgorithmDSA}, {Algorithm: dnsprobe.AlgorithmRSASHA1}, {Algorithm: dnsprobe.AlgorithmDSANSEC3SHA1}, {Algorithm: dnsprobe.AlgorithmRSASHA1NSEC3SHA1}, {Algorithm: dnsprobe.AlgorithmECCGOST}, {Algorithm: dnsprobe.AlgorithmSM2SM3}, {Algorithm: dnsprobe.AlgorithmECCGOST12}, {Algorithm: dnsprobe.AlgorithmED448}, {Algorithm: dnsprobe.AlgorithmMLDSA44}, {Algorithm: dnsprobe.AlgorithmMTLMLDSA44}, {Algorithm: 253}, {Algorithm: 254}, {Algorithm: 222}}, Delegations: []dnsprobe.DS{{DigestType: dnsprobe.DigestSHA1, Digest: make([]byte, 20)}, {DigestType: dnsprobe.DigestSHA256, Digest: make([]byte, 32)}, {DigestType: dnsprobe.DigestSHA384, Digest: make([]byte, 48)}, {DigestType: dnsprobe.DigestGOST94, Digest: make([]byte, 32)}, {DigestType: dnsprobe.DigestGOST12, Digest: make([]byte, 32)}, {DigestType: dnsprobe.DigestSM3, Digest: make([]byte, 32)}, {DigestType: 255}}},
		{Inconclusive: true},
		{Delegations: []dnsprobe.DS{{DigestType: dnsprobe.DigestSHA1}}},
		{Keys: []dnsprobe.DNSKey{{Algorithm: dnsprobe.AlgorithmRSASHA256, RSABits: 4096}, {Algorithm: dnsprobe.AlgorithmRSASHA512, RSABits: 3072}}},
		{Keys: []dnsprobe.DNSKey{{Algorithm: dnsprobe.AlgorithmRSASHA256, RSABits: 2048}}},
		{Keys: []dnsprobe.DNSKey{{Algorithm: dnsprobe.AlgorithmECDSAP256SHA256}}},
		{},
	} {
		for _, f := range dnschecks.Zone(obs) {
			got[f.Reason] = true
		}
	}
	for _, obs := range []dkimprobe.Observation{{Records: 2, Invalid: true, SHA1: true, Revoked: true, Testing: true, Keys: []dkimprobe.Key{{Type: dkimprobe.KeyRSA, RSABits: 4096}, {Type: dkimprobe.KeyRSA, RSABits: 2048}, {Type: dkimprobe.KeyRSA, RSABits: 1024}, {Type: dkimprobe.KeyEd25519}, {Type: dkimprobe.KeyUnknown}}}, {}} {
		for _, f := range dnschecks.DKIM(obs) {
			got[f.Reason] = true
		}
	}
	for r := range catalog.AllReasons() {
		if !got[r] {
			t.Errorf("declared reason never emitted: %s", r)
		}
	}
	for r := range got {
		if _, _, ok := catalog.ReasonByCode(r); !ok {
			t.Errorf("undeclared reason emitted: %s", r)
		}
	}
}
func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
func TestCatalogIsJSONSerializable(t *testing.T) {
	data, e := json.Marshal(catalog.Default)
	if e != nil {
		t.Fatal(e)
	}
	var roundTrip catalog.Registry
	if e = json.Unmarshal(data, &roundTrip); e != nil {
		t.Fatal(e)
	}
	second, err := json.Marshal(roundTrip)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, second) {
		t.Fatal("catalog JSON round trip changed serialized output")
	}
	if _, e := os.Stat("../go.mod"); e != nil {
		t.Fatal(e)
	}
}

func TestCatalogOutcomesAndAnchorsAreClosed(t *testing.T) {
	validOutcomes := map[catalog.Outcome]bool{catalog.Pass: true, catalog.Warn: true, catalog.Fail: true, catalog.Info: true, catalog.Skipped: true, catalog.Error: true}
	validAnchors := map[catalog.Anchor]bool{catalog.AnchorUnset: true, catalog.AnchorCNSA20: true, catalog.AnchorCNSA10: true, catalog.AnchorValsorda: true, catalog.AnchorLocalPolicy: true, catalog.AnchorAdvisory1: true, catalog.AnchorAdvisory2: true, catalog.AnchorAdvisory3: true, catalog.AnchorAdvisory4: true, catalog.AnchorAdvisory5: true, catalog.AnchorAdvisory6: true, catalog.AnchorIANADNSSEC: true}
	for _, tool := range catalog.Default.Tools {
		for _, check := range tool.Checks {
			for _, reason := range check.Reasons {
				for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
					outcome, ok := reason.Outcomes[profile]
					if !ok || !validOutcomes[outcome] {
						t.Errorf("%s %s has invalid %q outcome for %s", check.ID, reason.Code, outcome, profile)
					}
					anchor := reason.Anchors[profile]
					if !validAnchors[anchor] {
						t.Errorf("%s %s has invalid %q anchor for %s", check.ID, reason.Code, anchor, profile)
					}
				}
			}
		}
	}
}

func TestDifferentProfileOutcomesHaveNotes(t *testing.T) {
	for _, tool := range catalog.Default.Tools {
		for _, check := range tool.Checks {
			for _, reason := range check.Reasons {
				if reason.Outcomes[catalog.Pragmatic] == reason.Outcomes[catalog.CNSA] {
					continue
				}
				strictness := map[catalog.Profile]int{
					catalog.Pragmatic: noteStrictness(reason.Outcomes[catalog.Pragmatic]),
					catalog.CNSA:      noteStrictness(reason.Outcomes[catalog.CNSA]),
				}
				for profile, value := range strictness {
					if value > 0 && value > strictness[otherProfile(profile)] {
						if reason.Notes[profile] == "" || reason.Anchors[profile] == "" {
							t.Errorf("%s %s lacks %s strict-profile note or anchor", check.ID, reason.Code, profile)
						}
					}
				}
			}
		}
	}
}

func TestProfileNotesUseAccurateAnchorAttribution(t *testing.T) {
	for _, tool := range catalog.Default.Tools {
		for _, check := range tool.Checks {
			for _, reason := range check.Reasons {
				for profile, note := range reason.Notes {
					lower := strings.ToLower(note)
					if strings.Contains(lower, "prohibits") || strings.Contains(lower, "requires hybrid") {
						t.Errorf("%s %s has unsupported note %q", check.ID, reason.Code, note)
					}
					anchor := reason.Anchors[profile]
					var valid bool
					switch {
					case strings.HasPrefix(string(anchor), string(catalog.AnchorPrefixAdvisory)):
						number := strings.TrimPrefix(string(anchor), string(catalog.AnchorPrefixAdvisory))
						valid = strings.HasPrefix(note, "PP-26-4956 action "+number)
					case anchor == catalog.AnchorCNSA20:
						valid = strings.HasPrefix(note, "CNSA 2.0")
					case anchor == catalog.AnchorCNSA10:
						valid = strings.HasPrefix(note, "CNSA 1.0")
					case anchor == catalog.AnchorLocalPolicy:
						valid = strings.HasPrefix(note, "Local policy")
					case anchor == catalog.AnchorIANADNSSEC:
						valid = strings.HasPrefix(note, "IANA")
					default:
						t.Errorf("%s %s note has unhandled anchor %q", check.ID, reason.Code, anchor)
					}
					if !valid {
						t.Errorf("%s %s note %q does not match anchor %q", check.ID, reason.Code, note, anchor)
					}
				}
			}
		}
	}
}

func noteStrictness(outcome catalog.Outcome) int {
	switch outcome {
	case catalog.Fail:
		return 3
	case catalog.Warn:
		return 2
	case catalog.Pass, catalog.Info, catalog.Skipped:
		return 1
	default:
		return 0
	}
}

func otherProfile(profile catalog.Profile) catalog.Profile {
	if profile == catalog.Pragmatic {
		return catalog.CNSA
	}
	return catalog.Pragmatic
}

func TestRegisterDuplicateToolIDPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("Register accepted duplicate tool id")
		}
	}()
	catalog.Register(catalog.Tool{ID: catalog.ToolTLS})
}

func TestReasonForRestrictsLookupToTool(t *testing.T) {
	if _, ok := catalog.ReasonFor(catalog.ToolTLS, catalog.ReasonTLSGroupsDefaultHybrid); !ok {
		t.Fatal("tool reason missing")
	}
	if _, ok := catalog.ReasonFor(catalog.ToolSSH, catalog.ReasonTLSGroupsDefaultHybrid); ok {
		t.Fatal("reason escaped its tool")
	}
}

type schemaProperty string

const coverageProtocolField schemaProperty = "protocol"

func TestCoverageRowsMatchReportSchemaEnums(t *testing.T) {
	const identifierPattern = "^[a-z][a-z0-9-]{1,39}$"
	identifierRE := regexp.MustCompile(identifierPattern)
	data, err := os.ReadFile("../docs/schema/report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	defs := schema["$defs"].(map[string]any)
	coverageSource := defs["coverageSource"].(map[string]any)
	coverage := defs["coverage"].(map[string]any)
	props := coverage["properties"].(map[string]any)
	unsupported := props["protocolsNotSupported"].(map[string]any)["items"].(map[string]any)
	unsupportedProps := unsupported["properties"].(map[string]any)
	protocols := unsupportedProps[string(coverageProtocolField)].(map[string]any)
	transports := enumSet(t, unsupportedProps["transport"])
	reasons := enumSet(t, unsupportedProps["reason"])
	inventory := defs["inventory"].(map[string]any)["properties"].(map[string]any)
	identifierNodes := map[string]any{
		"target.tool":                                   defs["target"].(map[string]any)["properties"].(map[string]any)["tool"],
		"coverageSource":                                coverageSource,
		"coverage.protocolsSupported.items":             props["protocolsSupported"].(map[string]any)["items"],
		"coverage.protocolsNotSupported.items.protocol": protocols,
		"inventory.sockets.items.identified":            inventory["sockets"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["identified"],
		"inventory.names.sources.items":                 inventory["names"].(map[string]any)["properties"].(map[string]any)["sources"].(map[string]any)["items"],
		"inventory.software.items.source":               inventory["software"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["source"],
	}
	for field, raw := range identifierNodes {
		object, ok := raw.(map[string]any)
		if !ok || object["type"] != "string" || object["pattern"] != identifierPattern {
			t.Errorf("%s = %v; want string pattern %q", field, raw, identifierPattern)
			continue
		}
		if _, exists := object["enum"]; exists {
			t.Errorf("%s remains closed as an enum", field)
		}
	}
	for _, row := range catalog.OpenGaps() {
		protocol := string(row.Protocol)
		if !identifierRE.MatchString(protocol) {
			t.Errorf("coverage protocol %q does not match %q", protocol, identifierPattern)
		}
		if !transports[string(row.Transport)] || !reasons[string(row.Reason)] {
			t.Errorf("coverage transport or reason changed for %+v", row)
		}
	}
	for _, source := range catalog.CoverageSources {
		if !identifierRE.MatchString(string(source)) {
			t.Errorf("coverage source %q does not match %q", source, identifierPattern)
		}
	}
	for _, source := range catalog.SkippedReasons {
		if !enumSet(t, props["sourcesSkipped"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["reason"])[string(source)] {
			t.Errorf("skipped reason %q absent from schema enum", source)
		}
	}
	for _, proto := range catalog.SupportedProtocols() {
		if !identifierRE.MatchString(string(proto)) {
			t.Errorf("supported protocol %q does not match %q", proto, identifierPattern)
		}
	}
}

func enumSet(t *testing.T, raw any) map[string]bool {
	t.Helper()
	obj, ok := raw.(map[string]any)
	if !ok {
		t.Fatalf("schema enum object has type %T", raw)
	}
	values, ok := obj["enum"].([]any)
	if !ok {
		t.Fatalf("schema enum values have type %T", obj["enum"])
	}
	set := make(map[string]bool, len(values))
	for _, value := range values {
		set[value.(string)] = true
	}
	return set
}

func TestCatalogIdentifiersAppearInCatalogJSON(t *testing.T) {
	data, err := os.ReadFile("../testdata/golden/catalog.json")
	if err != nil {
		t.Fatal(err)
	}
	var registry catalog.Registry
	if err := json.Unmarshal(data, &registry); err != nil {
		t.Fatal(err)
	}
	tools, checks, reasons := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, tool := range registry.Tools {
		tools[string(tool.ID)] = true
		for _, check := range tool.Checks {
			checks[string(check.ID)] = true
			for _, reason := range check.Reasons {
				reasons[string(reason.Code)] = true
			}
		}
	}
	coverage := map[string]bool{}
	for _, row := range registry.Coverage {
		coverage[string(row.Protocol)+"\x00"+string(row.Reason)] = true
	}
	for _, id := range catalog.ToolIDs {
		if !tools[string(id)] {
			t.Errorf("tool id %q absent from catalog.json", id)
		}
	}
	for _, id := range catalog.CheckIDs {
		if !checks[string(id)] {
			t.Errorf("check id %q absent from catalog.json", id)
		}
	}
	for reason := range catalog.AllReasons() {
		if !reasons[string(reason)] {
			t.Errorf("reason %q absent from catalog.json", reason)
		}
	}
	for _, row := range catalog.OpenGaps() {
		key := string(row.Protocol) + "\x00" + string(row.Reason)
		if !coverage[key] {
			t.Errorf("coverage row %q/%q absent from catalog.json", row.Protocol, row.Reason)
		}
	}
}

func TestTLSConfReasonsAreEmitted(t *testing.T) {
	seen := map[catalog.Reason]bool{}
	add := func(o tlsconf.Observation) {
		for _, f := range catalog.RunChecks(catalog.ToolNginxConfig, catalog.Observations{catalog.ObservationLocal: o}) {
			seen[f.Reason] = true
		}
	}
	for _, group := range [][]catalog.Group{{catalog.GroupSecP384r1MLKEM1024}, {catalog.GroupX25519MLKEM768, catalog.GroupP384}, {catalog.GroupX25519MLKEM768, catalog.GroupX25519}, {catalog.GroupP384}} {
		add(tlsconf.Observation{Software: tlsconf.SoftwareNginx, Scope: tlsconf.ScopeServer, Groups: group, GroupsSource: tlsconf.ValueExplicit, Complete: true})
	}
	add(tlsconf.Observation{GroupsSource: tlsconf.ValueDefault, VersionSrc: tlsconf.ValueDefault, Complete: true})
	add(tlsconf.Observation{GroupsSource: tlsconf.ValueExplicit, UnknownGroups: true, Complete: true})
	add(tlsconf.Observation{GroupsSource: tlsconf.ValueExplicit, Unparsed: []tlsconf.Directive{tlsconf.DirectiveInclude}, Complete: true})
	add(tlsconf.Observation{GroupsSource: tlsconf.ValueExplicit, Unresolved: []tlsconf.Directive{tlsconf.DirectiveInclude}, Complete: false})
	for _, version := range []catalog.TLSVersion{catalog.VersionTLS13, catalog.VersionTLS12, catalog.VersionTLS10} {
		add(tlsconf.Observation{VersionSrc: tlsconf.ValueExplicit, MinVersion: version, Complete: true})
	}
	add(tlsconf.Observation{DHParamBits: 2048, Complete: true})
	add(tlsconf.Observation{DHParamBits: 3072, Complete: true})
	for _, f := range catalog.RunChecks(catalog.ToolPostfixConfig, catalog.Observations{catalog.ObservationLocal: tlsconf.Observation{Software: tlsconf.SoftwarePostfix, VersionScope: tlsconf.ScopeServer, VersionSrc: tlsconf.ValueExplicit, MinVersion: catalog.VersionTLS12, Complete: true}}) {
		seen[f.Reason] = true
	}
	for _, reason := range catalog.AllReasons() {
		if strings.HasPrefix(string(reason.Code), "tlsconf.") && !seen[reason.Code] {
			t.Errorf("declared reason never emitted: %s", reason.Code)
		}
	}
}

func TestCatalogEnumParsers(t *testing.T) {
	checks := []struct {
		name  string
		parse func(string) error
		value string
	}{
		{"scheme", func(s string) error { _, err := catalog.ParseScheme(s); return err }, string(catalog.SchemeTLS)},
		{"tool parser", func(s string) error { _, err := catalog.ParseToolID(s); return err }, string(catalog.ToolTLS)},
		{"check-parser", func(s string) error { _, err := catalog.ParseCheckID(s); return err }, string(catalog.CheckTLSGroups)},
		{"reason parser", func(s string) error { _, err := catalog.ParseReason(s); return err }, string(catalog.ReasonTLSGroupsDefaultHybrid)},
		{"profile-parser", func(s string) error { _, err := catalog.ParseProfile(s); return err }, string(catalog.Pragmatic)},
		{"outcome parser", func(s string) error { _, err := catalog.ParseOutcome(s); return err }, string(catalog.Warn)},
		{"anchor parser", func(s string) error { _, err := catalog.ParseAnchor(s); return err }, string(catalog.AnchorCNSA20)},
		{"kind parser", func(s string) error { _, err := catalog.ParseKind(s); return err }, string(catalog.KindTLS)},
		{"observation key", func(s string) error { _, err := catalog.ParseObservationKey(s); return err }, string(catalog.ObservationTLS)},
		{"network protocol", func(s string) error { _, err := catalog.ParseNetworkProtocol(s); return err }, string(catalog.NetworkTCP)},
		{"port hint label", func(s string) error { _, err := catalog.ParsePortHintLabel(s); return err }, string(catalog.PortHintPostgreSQL)},
		{"MySQL port hint label", func(s string) error { _, err := catalog.ParsePortHintLabel(s); return err }, string(catalog.PortHintMySQL)},
		{"upgrade protocol", func(s string) error { _, err := catalog.ParseUpgradeProtocol(s); return err }, string(catalog.UpgradeSMTP)},
		{"coverage source", func(s string) error { _, err := catalog.ParseCoverageSource(s); return err }, string(catalog.SourceNmapXML)},
		{"supported protocol", func(s string) error { _, err := catalog.ParseSupportedProtocol(s); return err }, string(catalog.SupportedTLS)},
		{"coverage protocol", func(s string) error { _, err := catalog.ParseCoverageProtocol(s); return err }, string(catalog.ProtocolLDAPS)},
		{"coverage transport", func(s string) error { _, err := catalog.ParseCoverageTransport(s); return err }, string(catalog.TransportTCP)},
		{"coverage reason", func(s string) error { _, err := catalog.ParseCoverageReason(s); return err }, string(catalog.CoverageNoTool)},
		{"planned coverage reason", func(s string) error { _, err := catalog.ParseCoverageReason(s); return err }, string(catalog.CoveragePlanned)},
		{"skipped reason", func(s string) error { _, err := catalog.ParseSkippedReason(s); return err }, string(catalog.CoverageRootRequired)},
		{"evidence key", func(s string) error { _, err := catalog.ParseEvidenceKey(s); return err }, string(catalog.EvidenceBanner)},
		{"QUIC unverified evidence key", func(s string) error { _, err := catalog.ParseEvidenceKey(s); return err }, string(catalog.EvidenceUnverified)},
		{"QUIC cap evidence key", func(s string) error { _, err := catalog.ParseEvidenceKey(s); return err }, string(catalog.EvidenceCapHits)},
		{"QUIC versions evidence key", func(s string) error { _, err := catalog.ParseEvidenceKey(s); return err }, string(catalog.EvidenceVersions)},
		{"reason group", func(s string) error { _, err := catalog.ParseReasonGroup(s); return err }, string(catalog.ReasonGroupSSHKEX)},
	}
	for _, check := range checks {
		t.Run(check.name, func(t *testing.T) {
			if err := check.parse(check.value); err != nil {
				t.Fatal(err)
			}
			if err := check.parse("invalid-enum"); err == nil {
				t.Fatal("accepted invalid enum")
			}
		})
	}
}

// localCheckFindings exercises every reason of the local audit checks.
func localCheckFindings() []catalog.Finding {
	var out []catalog.Finding
	out = append(out, sshdchecks.Config(sshdconfig.Observation{
		ExplicitDirectives: []sshdconfig.Directive{sshdconfig.DirectiveKexAlgorithms},
		ListsFromDefaults:  []sshdconfig.Directive{sshdconfig.DirectiveHostKeyAlgorithms},
		Unparsed:           []sshdconfig.Unparsed{{Directive: sshdconfig.DirectiveKexAlgorithms, Problem: sshdconfig.ProblemInMatchBlock}},
	})...)
	out = append(out, sshdchecks.Config(sshdconfig.Observation{FromSSHDT: true})...)
	for _, s := range []wireguard.Summary{{}, {Peers: 2}, {Peers: 2, WithoutPSK: 1, IndexesNoPSK: []int{1}}} {
		out = append(out, wireguardchecks.PSK(s)...)
	}
	sites := []caddyfile.Site{
		{Label: "a"},
		{Label: "b", CurvesSet: true, Curves: []caddyfile.Curve{caddyfile.CurveX25519MLKEM768, caddyfile.CurveSecp384r1}, MinProtocol: caddyfile.ProtocolTLS13},
		{Label: "c", CurvesSet: true, Curves: []caddyfile.Curve{caddyfile.CurveX25519}},
		{Label: "d", CurvesSet: true, Curves: []caddyfile.Curve{caddyfile.CurveSecp384r1}},
	}
	policies := []caddyfile.Site{
		{Label: "a"}, {Label: "b", KeyType: caddyfile.KeyTypeP384}, {Label: "c", KeyType: caddyfile.KeyTypeEd25519}, {Label: "d", KeyType: caddyfile.KeyTypeRSA2048},
	}
	out = append(out, caddychecks.TLS(caddyfile.Config{Sites: sites, KeyTypePolicies: policies})...)
	var keys []gnupg.Key
	for _, c := range []gnupg.Class{
		gnupg.ClassMLKEM1024, gnupg.ClassMLKEM768, gnupg.ClassMLDSA87, gnupg.ClassMLDSA65Or44, gnupg.ClassUnknown,
		gnupg.ClassRSA3072Plus, gnupg.ClassRSABelow3072, gnupg.ClassP384, gnupg.ClassP521, gnupg.ClassCurve25519,
		gnupg.ClassP256, gnupg.ClassDSAOrElgamal,
	} {
		keys = append(keys, gnupg.Key{Type: gnupg.RecordSubkey, Class: c, NoExpiry: c == gnupg.ClassP256})
	}
	out = append(out, gnupgchecks.Keys(gnupg.Listing{Keys: keys})...)
	for _, observation := range []tlsconf.Observation{
		{GroupsSource: tlsconf.ValueDefault, VersionSrc: tlsconf.ValueDefault, Complete: true},
		{GroupsSource: tlsconf.ValueExplicit, Groups: []catalog.Group{catalog.GroupSecP384r1MLKEM1024}, Complete: true},
		{GroupsSource: tlsconf.ValueExplicit, Groups: []catalog.Group{catalog.GroupX25519MLKEM768, catalog.GroupP384}, Complete: true},
		{GroupsSource: tlsconf.ValueExplicit, Groups: []catalog.Group{catalog.GroupX25519MLKEM768, catalog.GroupX25519}, Complete: true},
		{GroupsSource: tlsconf.ValueExplicit, Groups: []catalog.Group{catalog.GroupP384}, Complete: true},
		{GroupsSource: tlsconf.ValueExplicit, UnknownGroups: true, Complete: true},
		{GroupsSource: tlsconf.ValueExplicit, Unparsed: []tlsconf.Directive{tlsconf.DirectiveInclude}, Complete: true},
		{GroupsSource: tlsconf.ValueExplicit, Unresolved: []tlsconf.Directive{tlsconf.DirectiveInclude}, Complete: false},
		{VersionSrc: tlsconf.ValueExplicit, MinVersion: catalog.VersionTLS13, Complete: true},
		{VersionSrc: tlsconf.ValueExplicit, MinVersion: catalog.VersionTLS12, Complete: true},
		{VersionSrc: tlsconf.ValueExplicit, MinVersion: catalog.VersionTLS10, Complete: true},
		{Software: tlsconf.SoftwarePostfix, VersionScope: tlsconf.ScopeServer, VersionSrc: tlsconf.ValueExplicit, MinVersion: catalog.VersionTLS12, Complete: true},
		{DHParamBits: 2048, Complete: true},
		{DHParamBits: 3072, Complete: true},
	} {
		out = append(out, tlsconfchecks.Config(observation)...)
	}
	out = append(out, openVPNCheckFindings()...)
	return out
}
