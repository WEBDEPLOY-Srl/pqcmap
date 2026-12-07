// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

var cbomSerialNumber = regexp.MustCompile(`urn:uuid:[0-9a-f-]{36}`)

func TestScanCBOMMatchesRenderOfSameFakeReport(t *testing.T) {
	fake := func(_ context.Context, target targetArg, _ scanOptions) report.Target {
		observations := report.Observations{}
		if target.scheme == catalog.SchemeSSH {
			observations.SSH = sshprobe.Observation{Banner: "SSH-2.0-OpenSSH_9.6", KEXOffered: []string{"curve25519-sha256", "mlkem768x25519-sha256"}}
		} else {
			observations.TLS = tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: "X25519MLKEM768", CipherSuite: "TLS_AES_128_GCM_SHA256"}, Probes: []tlsprobe.Probe{{Offered: "X25519MLKEM768", Result: tlsprobe.Accepted}}}
		}
		return report.Target{ID: target.raw, Tool: catalog.ToolIDForScheme(target.scheme), Address: target.address, Name: target.name, Host: target.host, Source: target.source, Verdict: catalog.Pass,
			Findings: []report.Finding{}, Errors: []report.Error{}, Observations: observations}
	}
	registry := map[catalog.Scheme]scannerEntry{
		catalog.SchemeTLS:  {defaultPort: 443, fn: fake},
		catalog.SchemeSSH:  {defaultPort: 22, fn: fake},
		catalog.SchemeSMTP: {defaultPort: 25, fn: fake},
	}
	targets := []string{"tls://192.0.2.1:443", "ssh://192.0.2.2:22", "smtp://192.0.2.3:25"}
	args := func(format report.Format) []string {
		values := []string{"--format", string(format)}
		return append(values, targets...)
	}

	var scanOutput, scanErr bytes.Buffer
	if code := scanWithScanners(string(ProgramPQCMap), args(report.FormatCBOM), &scanOutput, &scanErr, registry); code != 0 {
		t.Fatalf("scan CBOM exit=%d stderr=%s", code, scanErr.String())
	}

	var reportOutput, reportErr bytes.Buffer
	if code := scanWithScanners(string(ProgramPQCMap), args(report.FormatJSON), &reportOutput, &reportErr, registry); code != 0 {
		t.Fatalf("scan report exit=%d stderr=%s", code, reportErr.String())
	}
	reportPath := filepath.Join(t.TempDir(), "stored-report.json")
	if err := os.WriteFile(reportPath, reportOutput.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	var rendered, renderErr bytes.Buffer
	if code := render(string(ProgramPQCMap), []string{"--format", string(report.FormatCBOM), reportPath}, &rendered, &renderErr); code != 0 {
		t.Fatalf("render CBOM exit=%d stderr=%s", code, renderErr.String())
	}
	if got, want := cbomSerialNumber.ReplaceAll(scanOutput.Bytes(), []byte("urn:uuid:normalized")), cbomSerialNumber.ReplaceAll(rendered.Bytes(), []byte("urn:uuid:normalized")); !bytes.Equal(got, want) {
		t.Fatalf("scan and render CBOM differ after serial normalization\nscan: %s\nrender: %s", got, want)
	}
}
