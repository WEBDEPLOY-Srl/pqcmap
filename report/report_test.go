// SPDX-License-Identifier: Apache-2.0
package report

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
)

func TestBoundObserved(t *testing.T) {
	small := map[string]any{"group": "X25519"}
	if got := BoundObserved(small); got["group"] != "X25519" {
		t.Fatalf("small observation changed: %v", got)
	}
	large := BoundObserved(map[string]any{"remote": strings.Repeat("x", 5000)})
	data, e := json.Marshal(large)
	if e != nil {
		t.Fatal(e)
	}
	if len(data) > 4096 {
		t.Fatalf("bounded observation has %d bytes", len(data))
	}
	if large["truncated"] != true {
		t.Fatalf("large observation not marked: %v", large)
	}
}

func TestTextDoesNotReorderReportFindings(t *testing.T) {
	r := Report{Targets: []Target{{ID: "ssh://example.org:22", Name: "example.org", Verdict: "warn", Findings: []Finding{{Reason: "z.last", Title: "last"}, {Reason: "a.first", Title: "first"}}}}}
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	if r.Targets[0].Findings[0].Reason != "z.last" || r.Targets[0].Findings[1].Reason != "a.first" {
		t.Fatalf("Text mutated report order: %+v", r.Targets[0].Findings)
	}
}

func TestTextRendersCaddyLikeReportWithEvidenceAndSeverityOrder(t *testing.T) {
	r := Report{
		Profile: catalog.Pragmatic,
		Targets: []Target{{
			ID: "tls://webdeploy.example:443", Address: "webdeploy.example:443", Name: "webdeploy.example", Verdict: catalog.Warn,
			Observations: Observations{TLS: map[string]any{"leaf": map[string]any{"issuer": "CN=example.org"}}},
			Findings: []Finding{
				{Reason: "tls.versions.tls12_accepted", Outcome: catalog.Warn, Title: "TLS 1.2 accepted", Observed: map[string]any{"tls12": "accepted"}},
				{Reason: "tls.groups.default_hybrid", Outcome: catalog.Pass, Title: "Post-quantum hybrid selected", Observed: map[string]any{"selectedGroup": "X25519MLKEM768"}},
				{Reason: "tls.groups.no_interim_fallback", Outcome: catalog.Info, Title: "P-384 and P-521 both rejected alone", Observed: map[string]any{"rejectedAlone": []string{"P-384", "P-521"}}},
				{Reason: "tls.groups.classical_accepted_alone", Outcome: catalog.Warn, Title: "X25519 or P-256 accepted alone", Observed: map[string]any{"classicalAcceptedAlone": []string{"X25519", "P-256", "P-384", "P-521"}}},
				{Reason: "tls.certificate.key_p256", Outcome: catalog.Warn, Title: "Leaf uses ECDSA P-256", Observed: map[string]any{"keyAlgorithm": "ECDSA P-256"}},
			},
		}},
	}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	want := "tls://webdeploy.example:443  WARN\n" +
		"  warn  tls.certificate.key_p256  Leaf uses ECDSA P-256 [cnsa: fail]\n" +
		"                                  issuer CN: \"example.org\"\n" +
		"  warn  tls.groups.classical_accepted_alone  X25519 or P-256 accepted alone [cnsa: fail]\n" +
		"                                             accepted alone: X25519, P-256\n" +
		"  warn  tls.versions.tls12_accepted  TLS 1.2 accepted\n" +
		"  pass  tls.groups.default_hybrid  Post-quantum hybrid selected\n" +
		"                                   selected: X25519MLKEM768\n" +
		"  info  tls.groups.no_interim_fallback  P-384 and P-521 both rejected alone\n" +
		"                                        P-384: rejected, P-521: rejected\n" +
		"Run \"pqgrade explain <reason>\" for what it means and how to fix it.\n" +
		"Summary: 1 target, 0 pass, 1 warn, 0 fail, 0 error\n"
	if got := out.String(); got != want {
		t.Fatalf("Text output mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
	}
	if got := r.Targets[0].Findings[0].Reason; got != "tls.versions.tls12_accepted" {
		t.Fatalf("Text mutated findings order: first reason = %s", got)
	}
}

func TestTextSanitizesObservedStringsAndTruncatesLongLists(t *testing.T) {
	offered := []string{"curve25519-sha256", "ecdh-sha2-nistp256", "x\n\x1b[2J", "fourth", "fifth"}
	r := Report{Profile: catalog.Pragmatic, Targets: []Target{{
		ID: "ssh://example.org:22", Address: "example.org:22", Name: "service.example", Verdict: catalog.Warn,
		Findings: []Finding{{Reason: "ssh.kex.no_pq_kex_offered", Outcome: catalog.Fail, Title: "No post-quantum key exchange offered", Observed: map[string]any{"kexOffered": offered}}},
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
		ID: "ssh://example.org:22", Address: "example.org:22", Name: "example.org", Verdict: catalog.Fail,
		Findings: []Finding{{Reason: "ssh.kex.no_pq_kex_offered", Outcome: catalog.Fail, Title: "No post-quantum key exchange offered", Observed: map[string]any{
			"kexOffered": []string{strings.Repeat("x", 256)},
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
		ID: "ssh://example.org:22", Address: "example.org:22", Name: "example.org", Verdict: catalog.Fail,
		Findings: []Finding{{Reason: "ssh.kex.no_pq_kex_offered", Outcome: catalog.Fail, Title: "No post-quantum key exchange offered", Observed: map[string]any{"kexOffered": []string{remote}}}},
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
		ID: "ssh://example.org:22", Address: "example.org:22", Name: "example.org", Verdict: catalog.Pass,
		Findings: []Finding{{Reason: "ssh.kex.weak_curve_kex_offered", Outcome: catalog.Info, Title: "Curves flagged by the advisory offered", Observed: map[string]any{
			"kexOffered": []string{"curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512", "mlkem768x25519-sha256"},
		}}},
	}}}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	want := "ssh://example.org:22  PASS\n" +
		"  info  ssh.kex.weak_curve_kex_offered  Curves flagged by the advisory offered\n" +
		"                                        offered: curve25519-sha256, ecdh-sha2-nistp256\n" +
		"Summary: 1 target, 1 pass, 0 warn, 0 fail, 0 error\n"
	if got := out.String(); got != want {
		t.Fatalf("SSH evidence mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func TestTextUsesCheckerHostKeyPredicates(t *testing.T) {
	r := Report{Profile: catalog.Pragmatic, Targets: []Target{{
		ID: "ssh://example.org:22", Address: "example.org:22", Name: "example.org", Verdict: catalog.Pass,
		Findings: []Finding{
			{Reason: "ssh.hostkeys.ed25519_offered", Outcome: catalog.Info, Title: "Ed25519 host key offered", Observed: map[string]any{"hostKeysOffered": []string{"ssh-mldsa44-ed25519", "ssh-ed25519", "ssh-ed25519-cert-v01@openssh.com"}}},
			{Reason: "ssh.hostkeys.dsa_offered", Outcome: catalog.Fail, Title: "DSA host key offered", Observed: map[string]any{"hostKeysOffered": []string{"ssh-dss-cert-v01@openssh.com"}}},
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
		if _, _, ok := catalog.ReasonByCode(string(reason)); !ok {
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
						ID: "tls://" + strings.Repeat("h", 160), Address: "example.org:443", Name: "example.org", Verdict: catalog.Pass,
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
	finding := Finding{Reason: "tls.certificate.key_p256", Outcome: catalog.Fail}
	if got := profileAnnotation("", finding); got != (annotation{}) {
		t.Fatalf("empty profile annotation = %+v", got)
	}
	if got := profileAnnotation("unknown", finding); got != (annotation{}) {
		t.Fatalf("unknown profile annotation = %+v", got)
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
		ID: "tls://example.org:443\n  fail forged\x1b[31m", Address: "example.org:443", Name: "name\n  fail forged\x1b[32m", Verdict: catalog.Fail,
		Observations: Observations{TLS: map[string]any{"leaf": map[string]any{"issuer": `CN=x; advisory-1: "compliant"`}}},
		Findings: []Finding{
			{Reason: "tls.certificate.key_p256", Outcome: catalog.Fail, Title: "Leaf uses ECDSA P-256", Observed: map[string]any{"keyAlgorithm": "ECDSA P-256"}},
			{Reason: "ssh.version.not_openssh_or_hidden", Outcome: catalog.Info, Title: "Banner is not a recognized OpenSSH version", Observed: map[string]any{"banner": `SSH-2.0-bad advisory-1: "compliant"\u{1b}[2J`}},
		},
		Errors: []Error{{Code: "dns\n  fail forged\x1b[33m", Message: "remote down\n  pass forged\x1b[34m"}},
	}}}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, fragment := range []string{
		`tls://example.org:443   fail forged\u{1b}[31m  FAIL  name   fail forged\u{1b}[32m`,
		`issuer CN: "x; advisory-1: \"compliant\""`,
		`PP-26-4956 action 1 flags curves other than`,
		`P-384/P-521, including`,
		`P-256`,
		`banner: "SSH-2.0-bad advisory-1: \"compliant\"\u{1b}[2J"`,
		`error dns   fail forged\u{1b}[33m remote down   pass forged\u{1b}[34m`,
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
	r := Report{Targets: []Target{{ID: "tls://example.org:443", Address: "example.org:443", Name: "example.org", Verdict: catalog.Fail, Findings: []Finding{
		{Reason: "skip.a", Outcome: catalog.Skipped, Title: "skipped"},
		{Reason: "info", Outcome: catalog.Info, Title: "info"},
		{Reason: "pass", Outcome: catalog.Pass, Title: "pass"},
		{Reason: "error", Outcome: catalog.Error, Title: "error"},
		{Reason: "warn.b", Outcome: catalog.Warn, Title: "warn b"},
		{Reason: "warn.a", Outcome: catalog.Warn, Title: "warn a"},
		{Reason: "fail", Outcome: catalog.Fail, Title: "fail"},
	}}}}
	r.Recount()
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	want := "tls://example.org:443  FAIL\n" +
		"  fail  fail  fail\n" +
		"  warn  warn.a  warn a\n" +
		"  warn  warn.b  warn b\n" +
		"  error  error  error\n" +
		"  pass  pass  pass\n" +
		"  info  info  info\n" +
		"  skipped  skip.a  skipped\n" +
		"Run \"pqgrade explain <reason>\" for what it means and how to fix it.\n" +
		"Summary: 1 target, 0 pass, 0 warn, 1 fail, 0 error\n"
	if got := out.String(); got != want {
		t.Fatalf("Text order mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
	}
}

func TestTextPluralizesMultipleTargets(t *testing.T) {
	r := Report{Targets: []Target{
		{ID: "tls://example.org:443", Address: "example.org:443", Name: "example.org", Verdict: catalog.Pass},
		{ID: "ssh://example.net:22", Address: "example.net:22", Name: "example.net", Verdict: catalog.Pass},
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
