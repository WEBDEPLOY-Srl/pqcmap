// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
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
	for _, args := range [][]string{{"--help"}, {"-h"}, {"help"}, {"help", "scan"}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 0 || !strings.Contains(out.String(), "usage: pqgrade") || errOut.Len() != 0 {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, out.String(), errOut.String())
		}
	}
}

func TestUnknownCommandPrintsUsageToStderr(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{"bogus"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "unknown command") || !strings.Contains(errOut.String(), "usage: pqgrade") {
		t.Fatalf("unknown command: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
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
	path := filepath.Join("..", "..", "testdata", "golden", "catalog.json")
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
var targetPortField = regexp.MustCompile(`("(?:id|address)"\s*:\s*"[^"\n]*):[0-9]+(")`)

func normalizeGolden(data []byte) []byte {
	data = bytes.ReplaceAll(data, []byte("0.1.1"), []byte("0.1.0"))
	data = generatedAtField.ReplaceAll(data, []byte(`${1}"2026-12-04T10:00:00Z"`))
	data = durationField.ReplaceAll(data, []byte(`${1}0`))
	data = fingerprintField.ReplaceAll(data, []byte(`${1}"normalized"`))
	data = certificateExpiryField.ReplaceAll(data, []byte(`${1}"2026-12-04T10:00:00Z"`))
	return targetPortField.ReplaceAll(data, []byte(`${1}:<port>${2}`))
}
