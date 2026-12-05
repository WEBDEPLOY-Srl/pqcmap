// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

var updateGolden = flag.Bool("update", false, "regenerate normalized synthetic JSON reports")

func TestReadOnlyCommands(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		contains string
	}{{[]string{"catalog", "--json"}, `"id": "tls"`}, {[]string{"explain", "tls.groups.classical_accepted_alone"}, "### tls.groups.classical_accepted_alone"}, {[]string{"explain", "ssh.kex"}, "# ssh.kex:"}, {[]string{"version"}, "pqgrade 0.1.1"}} {
		var out, errOut bytes.Buffer
		if code := run(tc.args, &out, &errOut); code != 0 {
			t.Fatalf("%v: code %d: %s", tc.args, code, errOut.String())
		}
		if !strings.Contains(out.String(), tc.contains) {
			t.Errorf("%v output missing %q", tc.args, tc.contains)
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"version", "--json"}, &out, &errOut); code != 0 {
		t.Fatal(code)
	}
	var value map[string]string
	if e := json.Unmarshal(out.Bytes(), &value); e != nil {
		t.Fatal(e)
	}
	if value["name"] != "pqgrade" || value["catalogVersion"] != catalog.CatalogVersion {
		t.Fatalf("version output: %v", value)
	}
}

func TestHelpCommandsPrintUsageAndExitZero(t *testing.T) {
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 0 || !strings.Contains(out.String(), "usage: pqgrade") || errOut.Len() != 0 {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, out.String(), errOut.String())
		}
	}
}

func TestCommandHelpPrintsFlagsAndExitsZero(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"help", "scan"}, "-profile"},
		{[]string{"scan", "-h"}, "-timeout"},
		{[]string{"scan", "--help"}, "-concurrency"},
		{[]string{"help", "catalog"}, "-json"},
		{[]string{"catalog", "-h"}, "-json"},
		{[]string{"catalog", "--help"}, "-json"},
		{[]string{"help", "version"}, "-json"},
		{[]string{"version", "-h"}, "-json"},
		{[]string{"version", "--help"}, "-json"},
		{[]string{"help", "explain"}, "usage: pqgrade explain CHECK-ID|REASON"},
		{[]string{"explain", "-h"}, "usage: pqgrade explain CHECK-ID|REASON"},
		{[]string{"explain", "--help"}, "usage: pqgrade explain CHECK-ID|REASON"},
	} {
		var out, errOut bytes.Buffer
		if code := run(tc.args, &out, &errOut); code != 0 || !strings.Contains(out.String()+errOut.String(), tc.want) {
			t.Errorf("%v: code=%d stdout=%q stderr=%q; want %q", tc.args, code, out.String(), errOut.String(), tc.want)
		}
	}
}

func TestUnknownCommandPrintsUsageToStderr(t *testing.T) {
	for _, args := range [][]string{{"bogus"}, {"help", "bogus"}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "unknown command") || !strings.Contains(errOut.String(), "usage: pqgrade") {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, out.String(), errOut.String())
		}
	}
}

func TestGoldenVersionNormalizationIsFieldScoped(t *testing.T) {
	input := []byte(`{"note":"release 0.1.1","scanner":{"version":"0.1.1"},"docUrl":"https://example.org/blob/v0.1.1/docs/check.md"}`)
	want := []byte(`{"note":"release 0.1.1","scanner":{"version":"0.1.0"},"docUrl":"https://example.org/blob/v0.1.0/docs/check.md"}`)
	if got := normalizeGolden(input); !bytes.Equal(got, want) {
		t.Fatalf("scoped version normalization\n got: %s\nwant: %s", got, want)
	}
}

func TestReportFileModeIsPrivate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report.json")
	f, err := openReportFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("report mode %04o, want 0600", got)
	}
}

func TestScannerBinaryDependenciesAreProjectOnly(t *testing.T) {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		t.Fatal("build information unavailable")
	}
	for _, dep := range info.Deps {
		if !strings.HasPrefix(dep.Path, "github.com/WEBDEPLOY-Srl/pqgrade") {
			t.Errorf("third-party dependency in scanner test binary: %s", dep.Path)
		}
	}
}

func TestCatalogJSONMatchesGolden(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"catalog", "--json"}, &out, &errOut); code != 0 {
		t.Fatalf("catalog exit = %d: %s", code, errOut.String())
	}
	path := filepath.Join("..", "testdata", "golden", "catalog.json")
	if *updateGolden {
		if err := os.WriteFile(path, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatal("catalog JSON differs; run go test -update")
	}
}

func TestExplainMatchesWholeReasonHeading(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"explain", "tls.groups.default_hybrid"}, &out, &errOut); code != 0 {
		t.Fatalf("explain returned %d: %s", code, errOut.String())
	}
	if strings.Contains(out.String(), "tls.groups.default_hybrid_cnsa") || !strings.HasPrefix(out.String(), "### tls.groups.default_hybrid\n") {
		t.Fatalf("wrong reason section: %s", out.String())
	}
}
func TestParseTarget(t *testing.T) {
	for _, tc := range []struct {
		raw, address string
		wantErr      bool
	}{
		{"tls://example.org", "example.org:443", false},
		{"ssh://example.org:2222", "example.org:2222", false},
		{"tls://[2001:db8::1]", "[2001:db8::1]:443", false},
		{"tls://example.org:99999", "", true},
		{"ssh://example.org:0", "", true},
		{"https://example.org", "", true},
		{"tls://user@example.org", "", true},
		{"tls://example.org/path", "", true},
	} {
		got, e := parseTarget(tc.raw, "")
		if tc.wantErr {
			if e == nil {
				t.Errorf("%s accepted", tc.raw)
			}
			continue
		}
		if e != nil {
			t.Errorf("%s: %v", tc.raw, e)
			continue
		}
		if got.address != tc.address {
			t.Errorf("%s address %s, want %s", tc.raw, got.address, tc.address)
		}
	}
}

func TestOutOfRangePortIsUsageError(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "tls://example.org:99999"}, &out, &errOut); code != 2 {
		t.Fatalf("scan exit = %d, want usage code 2; stderr=%s", code, errOut.String())
	}
}

func TestEveryReasonExplainUsesItsExactHeading(t *testing.T) {
	for _, tool := range catalog.Default.Tools {
		for _, check := range tool.Checks {
			for _, reason := range check.Reasons {
				var out, errOut bytes.Buffer
				if code := run([]string{"explain", string(reason.Code)}, &out, &errOut); code != 0 {
					t.Fatalf("%s: code %d: %s", reason.Code, code, errOut.String())
				}
				if !strings.HasPrefix(out.String(), "### "+string(reason.Code)+"\n") {
					t.Errorf("%s returned wrong heading: %s", reason.Code, out.String())
				}
			}
		}
	}
}
func TestScanExitCodePrecedence(t *testing.T) {
	r := report.Report{Targets: []report.Target{{Findings: []report.Finding{{Outcome: catalog.Warn}}}}}
	if got := scanExitCode(r, "fail"); got != 0 {
		t.Fatalf("below-threshold warning: %d", got)
	}
	if got := scanExitCode(r, "warn"); got != 1 {
		t.Fatalf("warning threshold: %d", got)
	}
	r.Targets = append(r.Targets, report.Target{Errors: []report.Error{{Code: "dns"}}})
	if got := scanExitCode(r, "fail"); got != 3 {
		t.Fatalf("probe error: %d", got)
	}
	r.Targets[0].Findings[0].Outcome = catalog.Fail
	if got := scanExitCode(r, "fail"); got != 1 {
		t.Fatalf("finding must beat probe error: %d", got)
	}
	r.Targets[0].Errors = []report.Error{{Stage: "internal", Code: "protocol"}}
	if got := scanExitCode(r, "fail"); got != 4 {
		t.Fatalf("internal error precedence: %d", got)
	}
}

var generatedAtField = regexp.MustCompile(`("generatedAt"\s*:\s*)"[^"]*"`)
var durationField = regexp.MustCompile(`("durationMs"\s*:\s*)[0-9]+`)
var fingerprintField = regexp.MustCompile(`("sha256"\s*:\s*)"[^"]*"`)
var certificateExpiryField = regexp.MustCompile(`("notAfter"\s*:\s*)"[^"]*"`)
var scannerVersionField = regexp.MustCompile(`("scanner"\s*:\s*\{[^}]*"version"\s*:\s*)"[^"]*"`)
var docURLVersionField = regexp.MustCompile(`("docUrl"\s*:\s*"[^"]*/blob/v)[^/]+(/docs/)`)
var targetPortField = regexp.MustCompile(`("(?:id|address)"\s*:\s*"[^"\n]*):[0-9]+(")`)

func normalizeGolden(data []byte) []byte {
	data = generatedAtField.ReplaceAll(data, []byte(`${1}"2026-12-04T10:00:00Z"`))
	data = durationField.ReplaceAll(data, []byte(`${1}0`))
	data = fingerprintField.ReplaceAll(data, []byte(`${1}"normalized"`))
	data = certificateExpiryField.ReplaceAll(data, []byte(`${1}"2026-12-04T10:00:00Z"`))
	data = scannerVersionField.ReplaceAll(data, []byte(`${1}"0.1.0"`))
	data = docURLVersionField.ReplaceAll(data, []byte(`${1}0.1.0${2}`))
	return targetPortField.ReplaceAll(data, []byte(`${1}:<port>${2}`))
}

func TestCommandRegistryIncludesPhaseTwoCommands(t *testing.T) {
	for _, name := range []string{"scan", "catalog", "explain", "version", "help"} {
		if _, ok := commands[name]; !ok {
			t.Errorf("command registry missing %q", name)
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"--help"}, &out, &errOut); code != 0 {
		t.Fatalf("help exit %d: %s", code, errOut.String())
	}
	last := ""
	for _, line := range strings.Split(out.String(), "\n") {
		if strings.HasPrefix(line, "  ") {
			name := strings.Fields(line)[0]
			if last > name {
				t.Fatalf("help commands not sorted: %q before %q", last, name)
			}
			last = name
		}
	}
}

func TestScannerRegistryAndSharedTargetParser(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate scanner registration did not panic")
		}
	}()
	registerScanner("tls", scanners["tls"])
}

func TestTargetParserErrorsAndLimit(t *testing.T) {
	for _, raw := range []string{"tls://example.org:2019", "ssh://example.org:2019"} {
		var out, errOut bytes.Buffer
		if code := run([]string{"scan", raw}, &out, &errOut); code != 2 || strings.TrimSpace(errOut.String()) != "port 2019 (Caddy admin API) is never probed" {
			t.Errorf("%s: exit=%d error=%q", raw, code, errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{"scan", "ftp://example.org"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "unknown target scheme") {
		t.Fatalf("unknown scheme exit=%d error=%q", code, errOut.String())
	}
	args := []string{"scan"}
	for i := 0; i < 257; i++ {
		args = append(args, "tls://example.org")
	}
	out.Reset()
	errOut.Reset()
	if code := run(args, &out, &errOut); code != 2 || strings.TrimSpace(errOut.String()) != "more than 256 targets; raise --max-targets" {
		t.Fatalf("default cap exit=%d error=%q", code, errOut.String())
	}
	parsed := make([]targetArg, 257)
	for i := range parsed {
		parsed[i], _ = parseTarget("tls://example.org", "")
	}
	if err := targetLimitError(len(parsed), 300); err != nil {
		t.Fatalf("--max-targets 300 rejected 257 parsed targets: %v", err)
	}
}

func TestCatalogDetectionAndCoverageJSONRoundTrip(t *testing.T) {
	var output, errOut bytes.Buffer
	if code := run([]string{"catalog", "--json"}, &output, &errOut); code != 0 {
		t.Fatalf("catalog exit=%d: %s", code, errOut.String())
	}
	var decoded catalog.Registry
	if err := json.Unmarshal(output.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if len(decoded.Tools) != len(catalog.Default.Tools) || len(decoded.Coverage) != len(catalog.CoverageRows) {
		t.Fatalf("catalog roundtrip: %d tools, %d coverage rows", len(decoded.Tools), len(decoded.Coverage))
	}
	for i, tool := range decoded.Tools {
		if !reflect.DeepEqual(tool.Detection, catalog.Detection{}) {
			t.Fatalf("tool %s detection changed: %#v", tool.ID, tool.Detection)
		}
		if tool.ID != catalog.Default.Tools[i].ID {
			t.Fatalf("tool order changed")
		}
	}
	if decoded.Coverage[0].Protocol != catalog.CoverageRows[0].Protocol || decoded.Coverage[len(decoded.Coverage)-1].Reason != catalog.CoverageRows[len(catalog.CoverageRows)-1].Reason {
		t.Fatalf("coverage rows did not round-trip")
	}
}

func TestRunTargetsMaxTargetsWithInjectedScanner(t *testing.T) {
	targets := make([]targetArg, 257)
	for i := range targets {
		targets[i], _ = parseTarget("tls://example.org", "")
	}
	fake := func(_ context.Context, target targetArg, _ scanOptions) report.Target {
		return report.Target{ID: target.raw, Tool: "tls", Address: target.address, Name: target.name}
	}
	got := runTargetsWithScanners(context.Background(), targets, scanOptions{concurrency: 8, MaxTargets: 300}, map[string]scanner{"tls": fake})
	if len(got) != 257 || got[0].ID == "" || got[256].ID == "" {
		t.Fatalf("--max-targets 300 returned %d targets", len(got))
	}
	if rejected := runTargetsWithScanners(context.Background(), targets, scanOptions{concurrency: 8, MaxTargets: 256}, map[string]scanner{"tls": fake}); rejected != nil {
		t.Fatalf("cap did not reject 257 targets: %d", len(rejected))
	}
}
