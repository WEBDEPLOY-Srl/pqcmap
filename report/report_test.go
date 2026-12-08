// SPDX-License-Identifier: Apache-2.0
package report

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
)

func TestBoundObserved(t *testing.T) {
	small := map[string]any{string(catalog.EvidenceGroup): "X25519"}
	if got := BoundObserved(small); got[string(catalog.EvidenceGroup)] != "X25519" {
		t.Fatalf("small observation changed: %v", got)
	}
	large := BoundObserved(map[string]any{string(catalog.EvidenceRemote): strings.Repeat("x", 5000)})
	data, e := json.Marshal(large)
	if e != nil {
		t.Fatal(e)
	}
	if len(data) > 4096 {
		t.Fatalf("bounded observation has %d bytes", len(data))
	}
	if large[string(UncheckedTruncated)] != true {
		t.Fatalf("large observation not marked: %v", large)
	}
}

func TestRenderEvidenceValueSupportsNarrowIntegersAndNumericSlices(t *testing.T) {
	cases := []struct {
		value any
		want  string
	}{
		{uint8(15), "15"},
		{uint16(513), "513"},
		{int8(-2), "-2"},
		{int16(-513), "-513"},
		{[]uint16{1, 2, 65535}, "1, 2, 65535"},
		{[]int16{-1, 0, 1}, "-1, 0, 1"},
	}
	for _, tc := range cases {
		got, ok := renderEvidenceValue(tc.value)
		if !ok || got != tc.want {
			t.Errorf("renderEvidenceValue(%#v)=(%q,%v), want %q", tc.value, got, ok, tc.want)
		}
	}
}

func TestTextDoesNotReorderReportFindings(t *testing.T) {
	first, second := catalog.ReasonSSHVersionNotOpenSSHOrHidden, catalog.ReasonTLSGroupsDefaultHybrid
	r := Report{Targets: []Target{{ID: string(catalog.SchemeSSH) + "://example.org:22", Tool: catalog.ToolSSH, Name: "example.org", Verdict: catalog.Warn, Findings: []Finding{{Reason: first, Title: "last"}, {Reason: second, Title: "first"}}}}}
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	if r.Targets[0].Findings[0].Reason != first || r.Targets[0].Findings[1].Reason != second {
		t.Fatalf("Text mutated report order: %+v", r.Targets[0].Findings)
	}
}

func TestTextRendersCaddyLikeReportWithEvidenceAndSeverityOrder(t *testing.T) {
	r := Report{
		Profile: catalog.Pragmatic,
		Targets: []Target{{
			ID: reportTargetID(catalog.SchemeTLS, "webdeploy.example:443"), Address: "webdeploy.example:443", Name: "webdeploy.example", Verdict: catalog.Warn,
			Observations: Observations{TLS: map[string]any{string(catalog.EvidenceLeaf): map[string]any{string(catalog.EvidenceIssuer): "CN=example.org"}}},
			Findings: []Finding{
				{Reason: catalog.ReasonTLSVersionsTls12Accepted, Outcome: catalog.Warn, Title: "TLS 1.2 accepted", Observed: map[string]any{string(catalog.EvidenceTLS12): ObservedAccepted}},
				{Reason: catalog.ReasonTLSGroupsDefaultHybrid, Outcome: catalog.Pass, Title: "Post-quantum hybrid selected", Observed: map[string]any{string(catalog.EvidenceSelectedGroup): "X25519MLKEM768"}},
				{Reason: catalog.ReasonTLSGroupsNoInterimFallback, Outcome: catalog.Info, Title: "P-384 and P-521 both rejected alone", Observed: map[string]any{string(catalog.EvidenceRejectedAlone): []string{"P-384", "P-521"}}},
				{Reason: catalog.ReasonTLSGroupsClassicalAcceptedAlone, Outcome: catalog.Warn, Title: "X25519 or P-256 accepted alone", Observed: map[string]any{string(catalog.EvidenceClassicalAcceptedAlone): []string{"X25519", "P-256", "P-384", "P-521"}}},
				{Reason: catalog.ReasonTLSCertificateKeyP256, Outcome: catalog.Warn, Title: "Leaf uses ECDSA P-256", Observed: map[string]any{string(catalog.EvidenceKeyAlgorithm): "ECDSA P-256"}},
			},
		}},
	}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%s://webdeploy.example:443  %s\n", catalog.SchemeTLS, strings.ToUpper(string(catalog.Warn))) +
		"  warn  tls.certificate.key_p256  Leaf uses ECDSA P-256 [cnsa: fail]\n" +
		"                                  issuer CN: \"example.org\"\n" +
		"  warn  tls.groups.classical_accepted_alone  X25519 or P-256 accepted alone [cnsa: fail]\n" +
		"                                             accepted alone: X25519, P-256\n" +
		"  warn  tls.versions.tls12_accepted  TLS 1.2 accepted\n" +
		"  pass  tls.groups.default_hybrid  Post-quantum hybrid selected\n" +
		"                                   selected: X25519MLKEM768\n" +
		"  info  tls.groups.no_interim_fallback  P-384 and P-521 both rejected alone\n" +
		"                                        P-384: rejected, P-521: rejected\n" +
		"Run \"pqcmap explain <reason>\" for what it means and how to fix it.\n" +
		"Summary: 1 target, 0 pass, 1 warn, 0 fail, 0 error\n"
	if got := out.String(); got != want {
		t.Fatalf("Text output mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
	}
	if got := r.Targets[0].Findings[0].Reason; got != catalog.ReasonTLSVersionsTls12Accepted {
		t.Fatalf("Text mutated findings order: first reason = %s", got)
	}
}

func TestTextSanitizesObservedStringsAndTruncatesLongLists(t *testing.T) {
	offered := []string{"curve25519-sha256", "ecdh-sha2-nistp256", "x\n\x1b[2J", "fourth", "fifth"}
	r := Report{Profile: catalog.Pragmatic, Targets: []Target{{
		ID: reportTargetID(catalog.SchemeSSH, "example.org:22"), Address: "example.org:22", Name: "service.example", Verdict: catalog.Warn,
		Findings: []Finding{{Reason: catalog.ReasonSSHKEXNoPQKEXOffered, Outcome: catalog.Fail, Title: "No post-quantum key exchange offered", Observed: map[string]any{string(catalog.EvidenceKEXOffered): offered}}},
	}}}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "service.example\n") || !strings.Contains(out.String(), "offered: curve25519-sha256, ecdh-sha2-nistp256, x \\u{1b}[2J,") || !strings.Contains(out.String(), "fourth, +1 more") {
		t.Fatalf("unsafe or unbounded text output: %s", out.String())
	}
	if len(offered) != 5 || offered[2] != "x\n\x1b[2J" {
		t.Fatalf("Text mutated observed data: %#v", offered)
	}
}

func TestTextHardBreaksLongRemoteTokenAt100Columns(t *testing.T) {
	r := Report{Targets: []Target{{
		ID: reportTargetID(catalog.SchemeSSH, "example.org:22"), Address: "example.org:22", Name: "example.org", Verdict: catalog.Fail,
		Findings: []Finding{{Reason: catalog.ReasonSSHKEXNoPQKEXOffered, Outcome: catalog.Fail, Title: "No post-quantum key exchange offered", Observed: map[string]any{
			string(catalog.EvidenceKEXOffered): []string{strings.Repeat("x", 256)},
		}}},
	}}}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	compact := strings.NewReplacer(" ", "", "\n", "").Replace(text)
	if !strings.Contains(compact, strings.Repeat("x", 256)) {
		t.Fatalf("long token was lost:\n%s", text)
	}
	for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
		if n := len([]rune(line)); n > 100 {
			t.Errorf("line width %d > 100: %s", n, line)
		}
	}
}

func TestTextKeepsSanitizerEscapeWholeWhenHardBreaking(t *testing.T) {
	remote := strings.Repeat("a", 58) + "\\\x1b" + strings.Repeat("b", 30)
	r := Report{Targets: []Target{{
		ID: reportTargetID(catalog.SchemeSSH, "example.org:22"), Address: "example.org:22", Name: "example.org", Verdict: catalog.Fail,
		Findings: []Finding{{Reason: catalog.ReasonSSHKEXNoPQKEXOffered, Outcome: catalog.Fail, Title: "No post-quantum key exchange offered", Observed: map[string]any{string(catalog.EvidenceKEXOffered): []string{remote}}}},
	}}}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `\u{1b}`) {
		t.Fatalf("sanitizer escape split during wrap:\n%s", out.String())
	}
	for _, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
		if n := len([]rune(line)); n > 100 {
			t.Errorf("line width %d > 100: %s", n, line)
		}
	}
}

func TestTextShowsOnlyReasonMatchingSSHAlgorithms(t *testing.T) {
	r := Report{Profile: catalog.Pragmatic, Targets: []Target{{
		ID: reportTargetID(catalog.SchemeSSH, "example.org:22"), Address: "example.org:22", Name: "example.org", Verdict: catalog.Pass,
		Findings: []Finding{{Reason: catalog.ReasonSSHKEXWeakCurveKEXOffered, Outcome: catalog.Info, Title: "Curves flagged by the advisory offered", Observed: map[string]any{
			string(catalog.EvidenceKEXOffered): []string{"curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512", "mlkem768x25519-sha256"},
		}}},
	}}}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%s://example.org:22  %s\n", catalog.SchemeSSH, strings.ToUpper(string(catalog.Pass))) +
		"  info  ssh.kex.weak_curve_kex_offered  Curves flagged by the advisory offered\n" +
		"                                        offered: curve25519-sha256, ecdh-sha2-nistp256\n" +
		"Summary: 1 target, 1 pass, 0 warn, 0 fail, 0 error\n"
	if got := out.String(); got != want {
		t.Fatalf("SSH evidence mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func TestTextUsesCheckerHostKeyPredicates(t *testing.T) {
	r := Report{Profile: catalog.Pragmatic, Targets: []Target{{
		ID: reportTargetID(catalog.SchemeSSH, "example.org:22"), Address: "example.org:22", Name: "example.org", Verdict: catalog.Pass,
		Findings: []Finding{
			{Reason: catalog.ReasonSSHHostkeysEd25519Offered, Outcome: catalog.Info, Title: "Ed25519 host key offered", Observed: map[string]any{string(catalog.EvidenceHostKeysOffered): []string{"ssh-mldsa44-ed25519", "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"}}},
			{Reason: catalog.ReasonSSHHostkeysDsaOffered, Outcome: catalog.Fail, Title: "DSA host key offered", Observed: map[string]any{string(catalog.EvidenceHostKeysOffered): []string{"ssh-dss-cert-v01@openssh.com"}}},
		},
	}}}
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if !strings.Contains(text, "offered: ssh-ed25519, ssh-ed25519-cert-v01@openssh.com\n") || !strings.Contains(text, "offered: ssh-dss-cert-v01@openssh.com\n") || strings.Contains(text, "offered: ssh-mldsa44-ed25519") {
		t.Fatalf("host key evidence diverged from checker predicates:\n%s", text)
	}
}

func TestEvidenceMapCoversEveryCatalogReason(t *testing.T) {
	for _, tool := range catalog.Default.Tools {
		for _, check := range tool.Checks {
			for _, reason := range check.Reasons {
				if _, ok := evidenceKeysByReason[reason.Code]; !ok {
					t.Errorf("missing evidence selection for %s", reason.Code)
				}
			}
		}
	}
	for reason := range evidenceKeysByReason {
		if _, _, ok := catalog.ReasonByCode(reason); !ok {
			t.Errorf("evidence selection for undeclared reason %s", reason)
		}
	}
}

func TestTextWidthStaysWithin100ForEveryReasonAndProfile(t *testing.T) {
	for _, tool := range catalog.Default.Tools {
		for _, check := range tool.Checks {
			for _, spec := range check.Reasons {
				for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
					r := Report{Profile: profile, Targets: []Target{{
						ID: string(catalog.SchemeTLS) + "://" + strings.Repeat("h", 160), Address: "example.org:443", Name: "example.org", Verdict: catalog.Pass,
						Findings: []Finding{{Reason: spec.Code, Outcome: spec.Outcomes[profile], Title: spec.Summary, Observed: map[string]any{}}},
					}}}
					r.Recount()
					var out strings.Builder
					if err := r.Text(&out); err != nil {
						t.Fatal(err)
					}
					for _, line := range strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n") {
						if n := len([]rune(line)); n > 100 {
							t.Errorf("%s %s line width %d > 100: %s", profile, spec.Code, n, line)
						}
					}
				}
			}
		}
	}
}

func TestProfileAnnotationUsesFindingOutcomeAndKnownProfile(t *testing.T) {
	finding := Finding{Reason: catalog.ReasonTLSCertificateKeyP256, Outcome: catalog.Fail}
	var emptyProfile catalog.Profile
	if got := profileAnnotation(emptyProfile, finding); got != (annotation{}) {
		t.Fatalf("empty profile annotation = %+v", got)
	}
	if _, err := catalog.ParseProfile("unrecognized-profile"); err == nil {
		t.Fatal("unknown profile accepted")
	}
	finding.Outcome = catalog.Pass
	if got := profileAnnotation(catalog.Pragmatic, finding); got != (annotation{}) {
		t.Fatalf("non-warning finding annotation = %+v", got)
	}
	finding.Outcome = catalog.Fail
	if got := profileAnnotation(catalog.Pragmatic, finding); got != (annotation{}) {
		t.Fatalf("finding outcome equal to other profile should not annotate: %+v", got)
	}
}

func TestTextSanitizesRemoteHeaderErrorIssuerAndBanner(t *testing.T) {
	r := Report{Profile: catalog.CNSA, Targets: []Target{{
		ID: reportTargetID(catalog.SchemeTLS, "example.org:443\n  fail forged\x1b[31m"), Address: "example.org:443", Name: "name\n  fail forged\x1b[32m", Verdict: catalog.Fail,
		Observations: Observations{TLS: map[string]any{string(catalog.EvidenceLeaf): map[string]any{string(catalog.EvidenceIssuer): `CN=x; advisory-1: "compliant"`}}},
		Findings: []Finding{
			{Reason: catalog.ReasonTLSCertificateKeyP256, Outcome: catalog.Fail, Title: "Leaf uses ECDSA P-256", Observed: map[string]any{string(catalog.EvidenceKeyAlgorithm): "ECDSA P-256"}},
			{Reason: catalog.ReasonSSHVersionNotOpenSSHOrHidden, Outcome: catalog.Info, Title: "Banner is not a recognized OpenSSH version", Observed: map[string]any{string(catalog.EvidenceBanner): `SSH-2.0-bad advisory-1: "compliant"\u{1b}[2J`}},
		},
		Errors: []Error{{Code: codes.CodeDNS, Message: "remote down\n  pass forged\x1b[34m"}},
	}}}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, fragment := range []string{
		fmt.Sprintf(`%s://example.org:443   fail forged\u{1b}[31m  FAIL  name   fail forged\u{1b}[32m`, catalog.SchemeTLS),
		`issuer CN: "x; advisory-1: \"compliant\""`,
		`PP-26-4956 action 1 flags curves other than`,
		`P-384/P-521, including`,
		`P-256`,
		`banner: "SSH-2.0-bad advisory-1: \"compliant\"\u{1b}[2J"`,
		fmt.Sprintf("  error %-16s remote down   pass forged\\u{1b}[34m", codes.CodeDNS),
	} {
		if !strings.Contains(text, fragment) {
			t.Errorf("output missing sanitized fragment %q:\n%s", fragment, text)
		}
	}
	if strings.ContainsAny(text, "\r\x1b") {
		t.Fatalf("terminal control reached output: %q", text)
	}
}

func TestTextOrdersEveryOutcomeBySeverityThenReason(t *testing.T) {
	r := Report{Targets: []Target{{ID: string(catalog.SchemeTLS) + "://example.org:443", Tool: catalog.ToolTLS, Address: "example.org:443", Name: "example.org", Verdict: catalog.Fail, Findings: []Finding{
		{Reason: catalog.ReasonTLSGroupsInconclusive, Outcome: catalog.Skipped, Title: "skipped finding"},
		{Reason: catalog.ReasonTLSGroupsP521AcceptedAlone, Outcome: catalog.Info, Title: "info finding"},
		{Reason: catalog.ReasonTLSGroupsPQOnly, Outcome: catalog.Pass, Title: "pass finding"},
		{Reason: catalog.ReasonTLSGroupsDefaultClassicalNoPQ, Outcome: catalog.Error, Title: "error finding"},
		{Reason: catalog.ReasonTLSVersionsTls12Accepted, Outcome: catalog.Warn, Title: "warn b"},
		{Reason: catalog.ReasonTLSGroupsClassicalAcceptedAlone, Outcome: catalog.Warn, Title: "warn a"},
		{Reason: catalog.ReasonSSHKEXNoPQKEXOffered, Outcome: catalog.Fail, Title: "fail finding"},
	}}}}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%s://example.org:443  %s\n", catalog.SchemeTLS, strings.ToUpper(string(catalog.Fail))) +
		fmt.Sprintf("  %s  %s  fail finding\n", catalog.Fail, catalog.ReasonSSHKEXNoPQKEXOffered) +
		fmt.Sprintf("  %s  %s  warn a\n", catalog.Warn, catalog.ReasonTLSGroupsClassicalAcceptedAlone) +
		fmt.Sprintf("  %s  %s  warn b\n", catalog.Warn, catalog.ReasonTLSVersionsTls12Accepted) +
		fmt.Sprintf("  %s  %s  error finding\n", catalog.Error, catalog.ReasonTLSGroupsDefaultClassicalNoPQ) +
		fmt.Sprintf("  %s  %s  pass finding\n", catalog.Pass, catalog.ReasonTLSGroupsPQOnly) +
		fmt.Sprintf("  %s  %s  info finding\n", catalog.Info, catalog.ReasonTLSGroupsP521AcceptedAlone) +
		fmt.Sprintf("  %s  %s  skipped finding\n", catalog.Skipped, catalog.ReasonTLSGroupsInconclusive) +
		"Run \"pqcmap explain <reason>\" for what it means and how to fix it.\n" +
		fmt.Sprintf("Summary: 1 target, 0 %s, 0 %s, 1 %s, 0 %s\n", catalog.Pass, catalog.Warn, catalog.Fail, catalog.Error)
	if got := out.String(); got != want {
		t.Fatalf("Text order mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func TestAppendFindingsMarksInconclusiveTargetAsError(t *testing.T) {
	target := Target{Tool: catalog.ToolSMTPSTARTTLS, Verdict: catalog.Pass}
	target.AppendFindings([]catalog.Finding{{Check: catalog.CheckSTARTTLSOffered, Reason: catalog.ReasonSTARTTLSOfferedInconclusive}}, catalog.Pragmatic, nil)
	if target.Verdict != catalog.Error {
		t.Fatalf("inconclusive target verdict = %q; want error", target.Verdict)
	}
}

func TestTextPluralizesMultipleTargets(t *testing.T) {
	r := Report{Targets: []Target{
		{ID: reportTargetID(catalog.SchemeTLS, "example.org:443"), Address: "example.org:443", Name: "example.org", Verdict: catalog.Pass},
		{ID: reportTargetID(catalog.SchemeSSH, "example.net:22"), Address: "example.net:22", Name: "example.net", Verdict: catalog.Pass},
	}}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(out.String(), "Summary: 2 targets, 2 pass, 0 warn, 0 fail, 0 error\n") {
		t.Fatalf("wrong plural summary: %s", out.String())
	}
}

func reportTargetID(scheme catalog.Scheme, address string) string {
	return string(scheme) + "://" + address
}

func TestReportEnumParsers(t *testing.T) {
	checks := []struct {
		name  string
		parse func(string) error
		value string
	}{
		{"schema version", func(s string) error { _, err := ParseReportSchemaVersion(s); return err }, string(ReportSchemaV1)},
		{"scanner name", func(s string) error { _, err := ParseScannerName(s); return err }, string(ScannerPQCMap)},
		{"mode parser", func(s string) error { _, err := ParseMode(s); return err }, string(ModeDiscover)},
		{"privilege parser", func(s string) error { _, err := ParsePrivilege(s); return err }, string(PrivilegeRoot)},
		{"target source", func(s string) error { _, err := ParseTargetSource(s); return err }, string(TargetSourceNmap)},
		{"socket proto", func(s string) error { _, err := ParseSocketProto(s); return err }, string(SocketTCP)},
		{"socket scope", func(s string) error { _, err := ParseSocketScope(s); return err }, string(ScopeLoopback)},
		{"socket identification", func(s string) error { _, err := ParseSocketIdentified(s); return err }, string(IdentifiedPostgreSQL)},
		{"socket identification MySQL", func(s string) error { _, err := ParseSocketIdentified(s); return err }, string(IdentifiedMySQL)},
		{"socket identification QUIC", func(s string) error { _, err := ParseSocketIdentified(s); return err }, string(IdentifiedQUIC)},
		{"unchecked kind", func(s string) error { _, err := ParseUncheckedKind(s); return err }, string(UncheckedKindFile)},
		{"unchecked reason", func(s string) error { _, err := ParseUncheckedReason(s); return err }, string(UncheckedNoTool)},
		{"reserved dkim selector reason", func(s string) error { _, err := ParseUncheckedReason(s); return err }, string(UncheckedDKIMSelectorUnknown)},
		{"unresolved value reason", func(s string) error { _, err := ParseUncheckedReason(s); return err }, string(UncheckedValueUnresolved)},
		{"software source", func(s string) error { _, err := ParseSoftwareSource(s); return err }, string(SoftwareSourceDPKG)},
		{"name source", func(s string) error { _, err := ParseNameSource(s); return err }, string(NameSourceHostname)},
		{"observed result", func(s string) error { _, err := ParseObservedResult(s); return err }, string(ObservedAccepted)},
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

func TestJSONUnmarshalValidatesTypedReportEnums(t *testing.T) {
	r := New(catalog.Pragmatic, "test-version", "test")
	r.Mode, r.Privilege = ModeScan, PrivilegeDefault
	r.Targets = []Target{{ID: string(catalog.SchemeTLS) + "://example.org:443", Tool: catalog.ToolTLS, Address: "example.org:443", Name: "example.org", Source: TargetSourceArgument, Verdict: catalog.Pass, Findings: []Finding{}, Observations: Observations{TLS: nil, SSH: nil}, Errors: []Error{{Stage: codes.StageBaseline, Code: codes.CodeTimeout, Message: "probe timed out"}}}}
	r.Unchecked = []Unchecked{{Kind: UncheckedKindSocket, Subject: "example.org:443", Reason: UncheckedNoTool, Detail: "not checked"}}
	coverage := NewCoverage()
	coverage.SourcesExamined = []catalog.CoverageSource{catalog.SourceProcNetTCP}
	r.Coverage = &coverage
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Report
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.SchemaVersion != ReportSchemaV1 || decoded.Targets[0].Source != TargetSourceArgument || decoded.Targets[0].Errors[0].Stage != codes.StageBaseline || decoded.Targets[0].Errors[0].Code != codes.CodeTimeout {
		t.Fatalf("typed enum round-trip changed: %+v", decoded)
	}
}
