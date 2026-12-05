// SPDX-License-Identifier: Apache-2.0
package catalog_test

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	sshchecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/ssh"
	tlschecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/tls"
	"github.com/WEBDEPLOY-Srl/pqgrade/docs"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/tlsprobe"
)

func TestCatalogDocsConsistent(t *testing.T) {
	for _, tool := range catalog.Default.Tools {
		for _, check := range tool.Checks {
			name := "checks/" + string(check.ID) + ".md"
			data, e := docs.Checks.ReadFile(name)
			if e != nil {
				t.Fatalf("%s: %v", name, e)
			}
			text := string(data)
			for _, section := range []string{"## What this check does", "## Why it matters", "## Results", "## How to fix", "## How to verify", "## References"} {
				if !strings.Contains(text, section) {
					t.Errorf("%s missing %s", name, section)
				}
			}
			var headings []string
			results := strings.Index(text, "## Results")
			remainder := text[results+len("## Results"):]
			end := strings.Index(remainder, "\n## ")
			if end >= 0 {
				remainder = remainder[:end]
			}
			for _, line := range strings.Split(remainder, "\n") {
				if strings.HasPrefix(line, "### ") {
					headings = append(headings, strings.TrimPrefix(line, "### "))
				}
			}
			if len(headings) != len(check.Reasons) {
				t.Errorf("%s: %d headings, %d catalog reasons", name, len(headings), len(check.Reasons))
			}
			for _, r := range check.Reasons {
				if !contains(headings, string(r.Code)) {
					t.Errorf("%s missing reason heading %s", name, r.Code)
				}
			}
		}
	}
}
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
	if !reflect.DeepEqual(catalog.Default, roundTrip) {
		t.Fatal("catalog JSON round trip changed the registry")
	}
	if _, e := os.Stat("../go.mod"); e != nil {
		t.Fatal(e)
	}
}

func TestCatalogOutcomesAndAnchorsAreClosed(t *testing.T) {
	validOutcomes := map[catalog.Outcome]bool{catalog.Pass: true, catalog.Warn: true, catalog.Fail: true, catalog.Info: true, catalog.Skipped: true, catalog.Error: true}
	validAnchors := map[catalog.Anchor]bool{catalog.AnchorUnset: true, catalog.AnchorCNSA20: true, catalog.AnchorCNSA10: true, catalog.AnchorValsorda: true, catalog.AnchorLocalPolicy: true, catalog.AnchorAdvisory1: true, catalog.AnchorAdvisory2: true, catalog.AnchorAdvisory3: true, catalog.AnchorAdvisory4: true, catalog.AnchorAdvisory5: true, catalog.AnchorAdvisory6: true}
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
	data, err := os.ReadFile("../docs/schema/report-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var schema map[string]any
	if err := json.Unmarshal(data, &schema); err != nil {
		t.Fatal(err)
	}
	defs := schema["$defs"].(map[string]any)
	coverageSource := enumSet(t, defs["coverageSource"])
	coverage := defs["coverage"].(map[string]any)
	props := coverage["properties"].(map[string]any)
	unsupported := props["protocolsNotSupported"].(map[string]any)["items"].(map[string]any)
	unsupportedProps := unsupported["properties"].(map[string]any)
	protocols := enumSet(t, unsupportedProps[string(coverageProtocolField)])
	transports := enumSet(t, unsupportedProps["transport"])
	reasons := enumSet(t, unsupportedProps["reason"])
	for _, row := range catalog.CoverageRows {
		for value, set := range map[string]map[string]bool{string(row.Protocol): protocols, string(row.Transport): transports, string(row.Reason): reasons} {
			if !set[value] {
				t.Errorf("catalog coverage value %q absent from schema enum", value)
			}
		}
	}
	for _, source := range catalog.CoverageSources {
		if !coverageSource[string(source)] {
			t.Errorf("coverage source %q absent from schema enum", source)
		}
	}
	for _, source := range catalog.SkippedReasons {
		if !enumSet(t, props["sourcesSkipped"].(map[string]any)["items"].(map[string]any)["properties"].(map[string]any)["reason"])[string(source)] {
			t.Errorf("skipped reason %q absent from schema enum", source)
		}
	}
	for _, proto := range catalog.SupportedProtocols {
		if !enumSet(t, props["protocolsSupported"].(map[string]any)["items"])[string(proto)] {
			t.Errorf("supported protocol %q absent from schema enum", proto)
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

func TestCatalogEnumParsers(t *testing.T) {
	checks := []struct {
		name  string
		parse func(string) error
		value string
	}{
		{"scheme", func(s string) error { _, err := catalog.ParseScheme(s); return err }, string(catalog.SchemeTLS)},
		{"tool", func(s string) error { _, err := catalog.ParseToolID(s); return err }, string(catalog.ToolTLS)},
		{"check-parser", func(s string) error { _, err := catalog.ParseCheckID(s); return err }, string(catalog.CheckTLSGroups)},
		{"reason", func(s string) error { _, err := catalog.ParseReason(s); return err }, string(catalog.ReasonTLSGroupsDefaultHybrid)},
		{"profile-parser", func(s string) error { _, err := catalog.ParseProfile(s); return err }, string(catalog.Pragmatic)},
		{"outcome", func(s string) error { _, err := catalog.ParseOutcome(s); return err }, string(catalog.Warn)},
		{"anchor", func(s string) error { _, err := catalog.ParseAnchor(s); return err }, string(catalog.AnchorCNSA20)},
		{"kind", func(s string) error { _, err := catalog.ParseKind(s); return err }, string(catalog.KindTLS)},
		{"observation key", func(s string) error { _, err := catalog.ParseObservationKey(s); return err }, string(catalog.ObservationTLS)},
		{"network protocol", func(s string) error { _, err := catalog.ParseNetworkProtocol(s); return err }, string(catalog.NetworkTCP)},
		{"upgrade protocol", func(s string) error { _, err := catalog.ParseUpgradeProtocol(s); return err }, string(catalog.UpgradeSMTP)},
		{"coverage source", func(s string) error { _, err := catalog.ParseCoverageSource(s); return err }, string(catalog.SourceNmapXML)},
		{"supported protocol", func(s string) error { _, err := catalog.ParseSupportedProtocol(s); return err }, string(catalog.SupportedTLS)},
		{"coverage protocol", func(s string) error { _, err := catalog.ParseCoverageProtocol(s); return err }, string(catalog.ProtocolLDAPS)},
		{"coverage transport", func(s string) error { _, err := catalog.ParseCoverageTransport(s); return err }, string(catalog.TransportTCP)},
		{"coverage reason", func(s string) error { _, err := catalog.ParseCoverageReason(s); return err }, string(catalog.CoverageNoTool)},
		{"skipped reason", func(s string) error { _, err := catalog.ParseSkippedReason(s); return err }, string(catalog.CoverageRootRequired)},
		{"evidence key", func(s string) error { _, err := catalog.ParseEvidenceKey(s); return err }, string(catalog.EvidenceBanner)},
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
