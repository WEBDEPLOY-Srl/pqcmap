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
		o := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: "1.3", SelectedGroup: selected}, HybridAccepted: hybrids, ClassicalAccepted: classical, Rejected: rejected}
		for _, s := range inconclusive {
			o.Inconclusive = append(o.Inconclusive, tlsprobe.Probe{Offered: s, Result: tlsprobe.Inconclusive, ErrorCode: "timeout"})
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
	for _, version := range []string{"1.3", "1.2"} {
		for _, res := range []tlsprobe.Result{tlsprobe.Accepted, tlsprobe.Rejected, tlsprobe.Inconclusive} {
			o := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: version}, TLS12: &tlsprobe.Probe{Result: res, ErrorCode: "timeout"}}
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
		if _, _, ok := catalog.ReasonByCode(string(r)); !ok {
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
	validAnchors := map[catalog.Anchor]bool{"": true, "cnsa-2.0": true, "cnsa-1.0": true, "valsorda": true, "local-policy": true, "advisory-1": true, "advisory-2": true, "advisory-3": true, "advisory-4": true, "advisory-5": true, "advisory-6": true}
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
					anchor := string(reason.Anchors[profile])
					var valid bool
					switch {
					case strings.HasPrefix(anchor, "advisory-"):
						number := strings.TrimPrefix(anchor, "advisory-")
						valid = strings.HasPrefix(note, "PP-26-4956 action "+number)
					case anchor == "cnsa-2.0":
						valid = strings.HasPrefix(note, "CNSA 2.0")
					case anchor == "cnsa-1.0":
						valid = strings.HasPrefix(note, "CNSA 1.0")
					case anchor == "local-policy":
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
	catalog.Register(catalog.Tool{ID: "tls"})
}

func TestReasonForRestrictsLookupToTool(t *testing.T) {
	if _, ok := catalog.ReasonFor("tls", "tls.groups.default_hybrid"); !ok {
		t.Fatal("tool reason missing")
	}
	if _, ok := catalog.ReasonFor("ssh", "tls.groups.default_hybrid"); ok {
		t.Fatal("reason escaped its tool")
	}
}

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
	protocols := enumSet(t, unsupportedProps["protocol"])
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
