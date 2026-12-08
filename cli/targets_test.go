// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func TestParseTargetsFileMetadataCommentsAndMixedSchemes(t *testing.T) {
	input := "# mail hosts\n\nhost=mail sni=smtp.example.org smtp://192.0.2.10:25\nhost=ops ssh://192.0.2.11:22\n"
	targets, err := parseTargets(strings.NewReader(input), 256)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 2 {
		t.Fatalf("targets = %d, want 2", len(targets))
	}
	if targets[0].scheme != catalog.SchemeSMTP || targets[0].host == nil || *targets[0].host != "mail" || targets[0].sni != "smtp.example.org" || targets[0].source != report.TargetSourceTargetsFile {
		t.Fatalf("SMTP target = %+v", targets[0])
	}
	if targets[1].scheme != catalog.SchemeSSH || targets[1].host == nil || *targets[1].host != "ops" {
		t.Fatalf("SSH target = %+v", targets[1])
	}
}

func TestTargetsFileSNIOverridesOrInheritsGlobalSNI(t *testing.T) {
	input := "smtp://mail.example.org:25\nsni=override.example.org imap://mail.example.org:143\n"
	targets, err := parseTargetsWithSNI(strings.NewReader(input), 256, "global.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if targets[0].sni != "global.example.org" || targets[1].sni != "override.example.org" {
		t.Fatalf("SNI values = %q, %q", targets[0].sni, targets[1].sni)
	}
}

func TestParseTargetsFileRejectsUnknownKeyPort2019ControlsAndBadUTF8(t *testing.T) {
	for _, input := range []string{
		"user=mail smtp://mail.example:25\n",
		"sni=mail.example ssh://mail.example:22\n",
		"tls://mail.example:2019\n",
		"smtp://mail.example:2019\n",
		"imap://mail.example:2019\n",
		"host=bad\x01 tls://mail.example\n",
		"tls://mail.\xffexample\n",
	} {
		if _, err := parseTargets(strings.NewReader(input), 256); !errors.Is(err, ErrInvalidTargetsFile) {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestParseTargetsFileBoundsLinesAndScanTargets(t *testing.T) {
	if targets, err := parseTargets(strings.NewReader("#"+strings.Repeat("x", maxTargetFileLineBytes-1)+"\n"), 256); err != nil || len(targets) != 0 {
		t.Fatalf("exact 1024-byte line: targets=%d error=%v", len(targets), err)
	}
	var lines strings.Builder
	for i := 0; i < maxTargetFileLines; i++ {
		lines.WriteString("# accepted\n")
	}
	if targets, err := parseTargets(strings.NewReader(lines.String()), 256); err != nil || len(targets) != 0 {
		t.Fatalf("exact 1000 lines: targets=%d error=%v", len(targets), err)
	}
	lines.Reset()
	for i := 0; i < 1001; i++ {
		lines.WriteString("# ignored\n")
	}
	if _, err := parseTargets(strings.NewReader(lines.String()), 2000); !errors.Is(err, ErrInvalidTargetsFile) {
		t.Fatal("accepted more than 1000 lines")
	}
	lines.Reset()
	for i := 0; i < 257; i++ {
		lines.WriteString("ssh://mail.example\n")
	}
	if _, err := parseTargets(strings.NewReader(lines.String()), 256); !errors.Is(err, ErrInvalidTargetsFile) || err.Error() != "more than 256 targets; raise --max-targets" {
		t.Fatalf("target cap error = %v", err)
	}
	if targets, err := parseTargets(strings.NewReader(strings.Repeat("ssh://mail.example\n", 257)), 300); err != nil || len(targets) != 257 {
		t.Fatalf("raised target cap: count=%d error=%v", len(targets), err)
	}
	if _, err := parseTargets(strings.NewReader("tls://"+strings.Repeat("h", 1100)+"\n"), 256); err == nil {
		t.Fatal("accepted a line over 1024 bytes")
	}
}

func TestLoadTargetsFileReadsStdinDash(t *testing.T) {
	previous := stdin
	defer func() { stdin = previous }()
	stdin = strings.NewReader("host=mail smtp://mail.example:25\n")
	targets, err := loadTargetsFile("-", 256)
	if err != nil {
		t.Fatal(err)
	}
	if len(targets) != 1 || targets[0].source != report.TargetSourceTargetsFile {
		t.Fatalf("stdin targets = %+v", targets)
	}
}

func TestScanTargetsRejectsSNIForSSHWithUsageExit(t *testing.T) {
	previous := stdin
	defer func() { stdin = previous }()
	stdin = strings.NewReader("sni=ssh.example ssh://ssh.example:22\n")
	var output, stderr bytes.Buffer
	if code := scan(string(ProgramPQCMap), []string{"--targets", operatorStdinPath}, &output, &stderr); code != 2 || !strings.Contains(stderr.String(), "sni is not supported for ssh targets") {
		t.Fatalf("SSH SNI target exit=%d stderr=%q", code, stderr.String())
	}
}

func TestScanTargetsFlagRejectsMixedTargetsAndInvalidFileBeforeDial(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte("service=mail smtp://mail.example:25\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var out, stderr bytes.Buffer
	if code := scan(string(ProgramPQCMap), []string{"--targets", path}, &out, &stderr); code != 2 || !strings.Contains(stderr.String(), "unknown targets-file key") {
		t.Fatalf("invalid targets file exit=%d stderr=%q", code, stderr.String())
	}
	out.Reset()
	stderr.Reset()
	if code := scan(string(ProgramPQCMap), []string{"--targets", path, "tls://example.org"}, &out, &stderr); code != 2 || !strings.Contains(stderr.String(), "invalid scan options") {
		t.Fatalf("mixed target sources exit=%d stderr=%q", code, stderr.String())
	}
}

func TestScanTargetsRejectsSymlinkFIFOAndMaxPlusOne(t *testing.T) {
	dir := t.TempDir()
	valid := filepath.Join(dir, "valid.txt")
	if err := os.WriteFile(valid, []byte("tls://example.org\n"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.txt")
	if err := os.Symlink(valid, link); err != nil {
		t.Fatal(err)
	}
	if code, stderr := scanTargetsPath(link); code != 2 {
		t.Fatalf("symlink scan exit=%d stderr=%q", code, stderr)
	}

	fifo := filepath.Join(dir, "targets.pipe")
	createFIFO(t, fifo, 0600)
	done := make(chan struct {
		code   int
		stderr string
	}, 1)
	go func() {
		code, stderr := scanTargetsPath(fifo)
		done <- struct {
			code   int
			stderr string
		}{code, stderr}
	}()
	select {
	case result := <-done:
		if result.code != 2 || !strings.Contains(result.stderr, "not a regular file") {
			t.Fatalf("FIFO scan exit=%d stderr=%q", result.code, result.stderr)
		}
	case <-time.After(time.Second):
		t.Fatal("FIFO targets scan blocked")
	}

	oversized := filepath.Join(dir, "oversized.txt")
	content := bytes.Repeat([]byte("#"), int(targetsFileMaxBytes)+1)
	if err := os.WriteFile(oversized, content, 0600); err != nil {
		t.Fatal(err)
	}
	if code, stderr := scanTargetsPath(oversized); code != 2 || !strings.Contains(stderr, "targets file larger than 1 MiB") {
		t.Fatalf("max+1 scan exit=%d stderr=%q", code, stderr)
	}
}

func scanTargetsPath(path string) (int, string) {
	var output, stderr bytes.Buffer
	code := scan(string(ProgramPQCMap), []string{"--targets", path}, &output, &stderr)
	return code, stderr.String()
}

func TestTargetsFileReportGolden(t *testing.T) {
	smtpCurves := []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}
	imapCurves := []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384, tls.X25519, tls.CurveP256, tls.CurveP521}
	smtpAddress, stopSMTP, smtpSessions := startMailTLSFake(t, catalog.UpgradeSMTP, smtpCurves)
	defer stopSMTP()
	imapAddress, stopIMAP, imapSessions := startMailTLSFake(t, catalog.UpgradeIMAP, imapCurves)
	defer stopIMAP()
	input := fmt.Sprintf("host=mail sni=mail.example smtp://%s\nhost=ops sni=mail.example imap://%s\n", smtpAddress, imapAddress)
	path := filepath.Join(t.TempDir(), "targets.txt")
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	targets, err := loadTargetsFile(path, 256)
	if err != nil {
		t.Fatal(err)
	}
	targetsReport, err := runTargets(context.Background(), targets, scanOptions{profile: catalog.Pragmatic, timeout: 3 * time.Second, concurrency: 1})
	if err != nil {
		t.Fatal(err)
	}
	if len(targetsReport) != 2 || targetsReport[0].Observations.STARTTLS == nil || targetsReport[1].Observations.STARTTLS == nil {
		t.Fatalf("targets report did not contain real mail observations: %+v", targetsReport)
	}
	if targetsReport[0].Observations.STARTTLS.Greeting != "220 mail.example ESMTP ready" || targetsReport[1].Observations.STARTTLS.Greeting != "* OK mail.example ready" {
		t.Fatalf("unexpected protocol greetings: %q / %q", targetsReport[0].Observations.STARTTLS.Greeting, targetsReport[1].Observations.STARTTLS.Greeting)
	}
	if smtpSessions() != 10 || imapSessions() != 10 {
		t.Fatalf("mail prelude sessions smtp=%d imap=%d, want 10 each", smtpSessions(), imapSessions())
	}
	r := report.New(catalog.Pragmatic, version, string(commitDevelopment))
	r.Mode = report.ModeScan
	r.Targets = targetsReport
	r.Recount()
	var output bytes.Buffer
	if err := r.JSON(&output); err != nil {
		t.Fatal(err)
	}
	writeOrCompareIntegrationGolden(t, "integration-targets-file.json", output.Bytes())
}
