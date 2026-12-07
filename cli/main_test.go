// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

var updateGolden = flag.Bool("update", false, "regenerate normalized synthetic JSON reports")

func TestReadOnlyCommands(t *testing.T) {
	for _, tc := range []struct {
		args     []string
		contains string
	}{{[]string{string(CommandCatalog), "-" + string(FlagJSON)}, fmt.Sprintf(`"id": "%s"`, catalog.ToolTLS)}, {[]string{string(CommandExplain), string(catalog.ReasonTLSGroupsClassicalAcceptedAlone)}, "### " + string(catalog.ReasonTLSGroupsClassicalAcceptedAlone)}, {[]string{string(CommandExplain), string(catalog.CheckSSHKEX)}, "# " + string(catalog.CheckSSHKEX) + ":"}, {[]string{string(CommandVersion)}, fmt.Sprintf("%s %s", ProgramPQCMap, version)}} {
		var out, errOut bytes.Buffer
		if code := run(tc.args, &out, &errOut); code != 0 {
			t.Fatalf("%v: code %d: %s", tc.args, code, errOut.String())
		}
		if !strings.Contains(out.String(), tc.contains) {
			t.Errorf("%v output missing %q", tc.args, tc.contains)
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{string(CommandVersion), "-" + string(FlagJSON)}, &out, &errOut); code != 0 {
		t.Fatal(code)
	}
	var value map[string]string
	if e := json.Unmarshal(out.Bytes(), &value); e != nil {
		t.Fatal(e)
	}
	if value["name"] != string(report.ScannerPQCMap) || value["catalogVersion"] != catalog.CatalogVersion {
		t.Fatalf("version output: %v", value)
	}
}

func TestHelpCommandsPrintUsageAndExitZero(t *testing.T) {
	for _, args := range [][]string{{string(FlagHelpLong)}, {string(FlagHelpShort)}, {string(CommandHelp)}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 0 || !strings.Contains(out.String(), "usage: pqcmap") || errOut.Len() != 0 {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, out.String(), errOut.String())
		}
	}
}

func TestCommandHelpPrintsFlagsAndExitsZero(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{string(CommandHelp), string(CommandScan)}, "-" + string(FlagProfile)},
		{[]string{string(CommandScan), string(FlagHelpShort)}, "-" + string(FlagTimeout)},
		{[]string{string(CommandScan), string(FlagHelpLong)}, "-" + string(FlagConcurrency)},
		{[]string{string(CommandHelp), string(CommandCatalog)}, "-" + string(FlagJSON)},
		{[]string{string(CommandCatalog), string(FlagHelpShort)}, "-" + string(FlagJSON)},
		{[]string{string(CommandCatalog), string(FlagHelpLong)}, "-" + string(FlagJSON)},
		{[]string{string(CommandHelp), string(CommandVersion)}, "-" + string(FlagJSON)},
		{[]string{string(CommandVersion), string(FlagHelpShort)}, "-" + string(FlagJSON)},
		{[]string{string(CommandVersion), string(FlagHelpLong)}, "-" + string(FlagJSON)},
		{[]string{string(CommandHelp), string(CommandExplain)}, "usage: pqcmap explain CHECK-ID|REASON"},
		{[]string{string(CommandExplain), string(FlagHelpShort)}, "usage: pqcmap explain CHECK-ID|REASON"},
		{[]string{string(CommandExplain), string(FlagHelpLong)}, "usage: pqcmap explain CHECK-ID|REASON"},
	} {
		var out, errOut bytes.Buffer
		if code := run(tc.args, &out, &errOut); code != 0 || !strings.Contains(out.String(), tc.want) || errOut.Len() != 0 {
			t.Errorf("%v: code=%d stdout=%q stderr=%q; want %q", tc.args, code, out.String(), errOut.String(), tc.want)
		}
	}
}

func TestCommandHelpFlagsWriteUsageToStdout(t *testing.T) {
	for _, command := range []CommandName{CommandScan, CommandCatalog, CommandExplain, CommandVersion} {
		for _, helpFlag := range []FlagName{FlagHelpShort, FlagHelpLong} {
			t.Run(string(command)+"/"+string(helpFlag), func(t *testing.T) {
				var out, errOut bytes.Buffer
				if code := run([]string{string(command), string(helpFlag)}, &out, &errOut); code != 0 {
					t.Fatalf("exit=%d stderr=%q", code, errOut.String())
				}
				if !strings.Contains(out.String(), "usage: pqcmap "+string(command)) || errOut.Len() != 0 {
					t.Fatalf("stdout=%q stderr=%q", out.String(), errOut.String())
				}
			})
		}
	}
}

func TestUnknownCommandPrintsUsageToStderr(t *testing.T) {
	for _, args := range [][]string{{"bogus"}, {string(CommandHelp), "bogus"}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "unknown command") || !strings.Contains(errOut.String(), "usage: pqcmap") {
			t.Errorf("%v: code=%d stdout=%q stderr=%q", args, code, out.String(), errOut.String())
		}
	}
}

func TestGoldenVersionNormalizationIsFieldScoped(t *testing.T) {
	input := []byte(fmt.Sprintf(`{"note":"release test-version","scanner":{"version":"%s"},"docUrl":"https://example.org/blob/v%s/docs/check.md"}`, version, version))
	want := []byte(fmt.Sprintf(`{"note":"release test-version","scanner":{"version":"%s"},"docUrl":"https://example.org/blob/v%s/docs/check.md"}`, version, version))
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
		if !strings.HasPrefix(dep.Path, "github.com/WEBDEPLOY-Srl/pqcmap") {
			t.Errorf("third-party dependency in scanner test binary: %s", dep.Path)
		}
	}
}

func TestCatalogJSONMatchesGolden(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{string(CommandCatalog), "-" + string(FlagJSON)}, &out, &errOut); code != 0 {
		t.Fatalf("catalog exit = %d: %s", code, errOut.String())
	}
	if !strings.Contains(out.String(), fmt.Sprintf(`"catalogVersion": "%s"`, catalog.CatalogVersion)) {
		t.Fatalf("catalog JSON omits catalog version %s", catalog.CatalogVersion)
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
		t.Fatalf("%s JSON differs; run go test -update", CommandCatalog)
	}
}

func TestExplainMatchesWholeReasonHeading(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := run([]string{string(CommandExplain), string(catalog.ReasonTLSGroupsDefaultHybrid)}, &out, &errOut); code != 0 {
		t.Fatalf("explain returned %d: %s", code, errOut.String())
	}
	if strings.Contains(out.String(), string(catalog.ReasonTLSGroupsDefaultHybridCNSA)) || !strings.HasPrefix(out.String(), "### "+string(catalog.ReasonTLSGroupsDefaultHybrid)+"\n") {
		t.Fatalf("wrong reason section: %s", out.String())
	}
}
func TestParseTarget(t *testing.T) {
	for _, tc := range []struct {
		raw, address string
		wantErr      bool
	}{
		{string(catalog.SchemeTLS) + "://example.org", "example.org:443", false},
		{string(catalog.SchemeSSH) + "://example.org:2222", "example.org:2222", false},
		{string(catalog.SchemeSMTP) + "://example.org", "example.org:25", false},
		{string(catalog.SchemeIMAP) + "://example.org", "example.org:143", false},
		{string(catalog.SchemeTLS) + "://[2001:db8::1]", "[2001:db8::1]:443", false},
		{string(catalog.SchemeTLS) + "://example.org:99999", "", true},
		{string(catalog.SchemeSMTP) + "://example.org:2019", "", true},
		{string(catalog.SchemeIMAP) + "://example.org:2019", "", true},
		{string(catalog.SchemeSSH) + "://example.org:0", "", true},
		{"https://example.org", "", true},
		{string(catalog.SchemeTLS) + "://user@example.org", "", true},
		{string(catalog.SchemeTLS) + "://example.org/path", "", true},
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
	if code := run([]string{string(CommandScan), string(catalog.SchemeTLS) + "://example.org:99999"}, &out, &errOut); code != 2 {
		t.Fatalf("scan exit = %d, want usage code 2; stderr=%s", code, errOut.String())
	}
}

func TestEveryReasonExplainUsesItsExactHeading(t *testing.T) {
	for _, tool := range catalog.Default.Tools {
		for _, check := range tool.Checks {
			for _, reason := range check.Reasons {
				var out, errOut bytes.Buffer
				if code := run([]string{string(CommandExplain), string(reason.Code)}, &out, &errOut); code != 0 {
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
	if got := scanExitCode(r, catalog.Fail); got != 0 {
		t.Fatalf("below-threshold warning: %d", got)
	}
	if got := scanExitCode(r, catalog.Warn); got != 1 {
		t.Fatalf("warning threshold: %d", got)
	}
	r.Targets = append(r.Targets, report.Target{Errors: []report.Error{{Code: codes.CodeDNS}}})
	if got := scanExitCode(r, catalog.Fail); got != 3 {
		t.Fatalf("probe error: %d", got)
	}
	r.Targets[0].Findings[0].Outcome = catalog.Fail
	if got := scanExitCode(r, catalog.Fail); got != 1 {
		t.Fatalf("finding must beat probe error: %d", got)
	}
	r.Targets[0].Errors = []report.Error{{Stage: codes.StageInternal, Code: codes.CodeProtocol}}
	if got := scanExitCode(r, catalog.Fail); got != 4 {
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
	data = scannerVersionField.ReplaceAll(data, []byte(`${1}"`+version+`"`))
	data = docURLVersionField.ReplaceAll(data, []byte(`${1}`+version+`${2}`))
	return targetPortField.ReplaceAll(data, []byte(`${1}:<port>${2}`))
}

func TestCommandRegistryIncludesPhaseTwoCommands(t *testing.T) {
	for _, name := range []CommandName{CommandScan, CommandCatalog, CommandExplain, CommandVersion, CommandHelp, CommandRender} {
		c, ok := commands[name]
		if !ok {
			t.Errorf("command registry missing %q", name)
		} else if c.usage == nil {
			t.Errorf("command %q has no registry usage", name)
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{string(FlagHelpLong)}, &out, &errOut); code != 0 {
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
	if !strings.Contains(out.String(), "usage: pqcmap <command> [flags]") {
		t.Fatalf("top-level header missing registry form: %q", out.String())
	}
}

func TestScannerRegistryAndSharedTargetParser(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("duplicate scanner registration did not panic")
		}
	}()
	registerScanner(catalog.SchemeTLS, 443, scanners[catalog.SchemeTLS].fn)
}

func TestParseTargetUsesRegisteredSchemeDefaultPort(t *testing.T) {
	const testScheme catalog.Scheme = "test-scheme"
	registerScanner(testScheme, 2525, func(context.Context, targetArg, scanOptions) report.Target { return report.Target{} })
	defer delete(scanners, testScheme)
	target, err := parseTarget(string(testScheme)+"://example.org", "")
	if err != nil {
		t.Fatal(err)
	}
	if target.address != "example.org:2525" {
		t.Fatalf("default address=%q, want example.org:2525", target.address)
	}
}

func TestTargetParserErrorsAndLimit(t *testing.T) {
	for _, raw := range []string{string(catalog.SchemeTLS) + "://example.org:2019", string(catalog.SchemeSSH) + "://example.org:2019", string(catalog.SchemeSMTP) + "://example.org:2019", string(catalog.SchemeIMAP) + "://example.org:2019"} {
		var out, errOut bytes.Buffer
		if code := run([]string{string(CommandScan), raw}, &out, &errOut); code != 2 || strings.TrimSpace(errOut.String()) != "port 2019 (Caddy admin API) is never probed" {
			t.Errorf("%s: exit=%d error=%q", raw, code, errOut.String())
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{string(CommandScan), "ftp://example.org"}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "unknown target scheme") {
		t.Fatalf("unknown scheme exit=%d error=%q", code, errOut.String())
	}
	args := []string{string(CommandScan)}
	for i := 0; i < 257; i++ {
		args = append(args, string(catalog.SchemeTLS)+"://example.org")
	}
	out.Reset()
	errOut.Reset()
	if code := run(args, &out, &errOut); code != 2 || strings.TrimSpace(errOut.String()) != "more than 256 targets; raise --max-targets" {
		t.Fatalf("default cap exit=%d error=%q", code, errOut.String())
	}
	parsed := make([]targetArg, 257)
	for i := range parsed {
		parsed[i], _ = parseTarget(string(catalog.SchemeTLS)+"://example.org", "")
	}
	if err := targetLimitError(len(parsed), 300); err != nil {
		t.Fatalf("--max-targets 300 rejected 257 parsed targets: %v", err)
	}
}

func TestCatalogDetectionAndCoverageJSONRoundTrip(t *testing.T) {
	var output, errOut bytes.Buffer
	if code := run([]string{string(CommandCatalog), "-" + string(FlagJSON)}, &output, &errOut); code != 0 {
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
		if !reflect.DeepEqual(tool.Detection, catalog.Default.Tools[i].Detection) {
			t.Fatalf("tool %s detection did not round-trip: %#v", tool.ID, tool.Detection)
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
		targets[i], _ = parseTarget(string(catalog.SchemeTLS)+"://example.org", "")
	}
	fake := func(_ context.Context, target targetArg, _ scanOptions) report.Target {
		return report.Target{ID: target.raw, Tool: catalog.ToolTLS, Address: target.address, Name: target.name}
	}
	registry := map[catalog.Scheme]scannerEntry{catalog.SchemeTLS: {defaultPort: 443, fn: fake}}
	got, err := runTargetsWithScanners(context.Background(), targets, scanOptions{concurrency: 8, MaxTargets: 300}, registry)
	if err != nil || len(got) != 257 || got[0].ID == "" || got[256].ID == "" {
		t.Fatalf("--max-targets 300 returned %d targets, error %v", len(got), err)
	}
	if rejected, err := runTargetsWithScanners(context.Background(), targets, scanOptions{concurrency: 8, MaxTargets: 256}, registry); err == nil || rejected != nil {
		t.Fatalf("cap error=%v, targets=%d; want explicit error and no targets", err, len(rejected))
	}
	if _, err := runTargetsWithScanners(context.Background(), targets[:1], scanOptions{}, map[catalog.Scheme]scannerEntry{}); err == nil || !strings.Contains(err.Error(), "unknown target scheme") {
		t.Fatalf("unregistered scheme error=%v", err)
	}
}

func TestRunTargetsRejectsAddressOverridePort2019BeforeScanner(t *testing.T) {
	calls := 0
	fake := func(_ context.Context, target targetArg, _ scanOptions) report.Target {
		calls++
		return report.Target{ID: target.raw}
	}
	target := targetArg{raw: string(catalog.SchemeTLS) + "://example.org:443", scheme: catalog.SchemeTLS, address: "example.org:443", addressOverride: "127.0.0.1:2019", name: "example.org"}
	got, err := runTargetsWithScanners(context.Background(), []targetArg{target}, scanOptions{}, map[catalog.Scheme]scannerEntry{catalog.SchemeTLS: {defaultPort: 443, fn: fake}})
	if err == nil || err.Error() != "port 2019 (Caddy admin API) is never probed" || got != nil || calls != 0 {
		t.Fatalf("targets=%v error=%v scanner calls=%d", got, err, calls)
	}
}

func TestCLIEnumParsers(t *testing.T) {
	if got, err := ParseCommandName(string(CommandScan)); err != nil || got != CommandScan {
		t.Fatalf("command=%q err=%v", got, err)
	}
	if _, err := ParseCommandName("unknown-command"); err == nil {
		t.Fatal("accepted unknown command")
	}
	if got, err := ParseFlagName(string(FlagMaxTargets)); err != nil || got != FlagMaxTargets {
		t.Fatalf("flag=%q err=%v", got, err)
	}
	if _, err := ParseFlagName("unknown-flag"); err == nil {
		t.Fatal("accepted unknown flag")
	}
	if got, err := ParseOutputFormat(string(FormatJSON)); err != nil || got != FormatJSON {
		t.Fatalf("format=%q err=%v", got, err)
	}
	if _, err := ParseOutputFormat("unknown-format"); err == nil {
		t.Fatal("accepted unknown output format")
	}
	if got, err := ParseTargetScheme(string(catalog.SchemeTLS)); err != nil || got != catalog.SchemeTLS {
		t.Fatalf("scheme=%q err=%v", got, err)
	}
	if _, err := ParseTargetScheme("unknown-scheme"); err == nil {
		t.Fatal("accepted unknown target scheme")
	}
}
