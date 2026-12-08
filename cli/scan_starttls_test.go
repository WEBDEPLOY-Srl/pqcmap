// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/starttls"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type testSMTPCommand string

const testSMTPStartTLSCommand testSMTPCommand = "STARTTLS\r\n"

func TestSMTPAndIMAPExactReasonsAndTLS12ProfileOutcomes(t *testing.T) {
	baseTLS := tlsprobe.Observation{
		Baseline:       tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: "X25519MLKEM768"},
		HybridAccepted: []string{"X25519MLKEM768"}, ClassicalAccepted: []string{"X25519"},
		TLS12: &tlsprobe.Probe{Result: tlsprobe.Accepted}, Leaf: &tlsprobe.Leaf{KeyAlgorithm: "RSA-2048"},
	}
	want := map[catalog.Reason]bool{
		catalog.ReasonSTARTTLSOfferedYes:              true,
		catalog.ReasonTLSGroupsDefaultHybrid:          true,
		catalog.ReasonTLSGroupsClassicalAcceptedAlone: true,
		catalog.ReasonTLSVersionsTls12Accepted:        true,
		catalog.ReasonTLSCertificateKeyRSA2048To3071:  true,
	}
	for _, tc := range []struct {
		scheme   catalog.Scheme
		protocol catalog.UpgradeProtocol
		tool     catalog.ToolID
		port     string
		scan     func(context.Context, starttls.Options) starttls.Observation
	}{
		{catalog.SchemeSMTP, catalog.UpgradeSMTP, catalog.ToolSMTPSTARTTLS, "25", starttls.ScanSMTP},
		{catalog.SchemeIMAP, catalog.UpgradeIMAP, catalog.ToolIMAPSTARTTLS, "143", starttls.ScanIMAP},
	} {
		for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
			t.Run(string(tc.scheme)+"/"+string(profile), func(t *testing.T) {
				host := "mail"
				target := targetArg{raw: string(tc.scheme) + "://mail.example:" + tc.port, address: "mail.example:" + tc.port, name: "mail.example", sni: "mail.example", host: &host, source: report.TargetSourceTargetsFile}
				fake := func(context.Context, starttls.Options) starttls.Observation {
					return starttls.Observation{Protocol: tc.protocol, Outcome: starttls.OfferYes, Offered: true, Greeting: "ready", EHLOExtensions: []string{}, Capabilities: []string{}, TLS: &baseTLS}
				}
				got := scanSTARTTLS(context.Background(), target, scanOptions{profile: profile, timeout: time.Second}, tc.tool, fake)
				if got.Host == nil || *got.Host != host || got.Source != report.TargetSourceTargetsFile {
					t.Fatalf("target metadata lost: %+v", got)
				}
				reasons := map[catalog.Reason]bool{}
				for _, finding := range got.Findings {
					reasons[finding.Reason] = true
				}
				if !reflect.DeepEqual(reasons, want) {
					t.Fatalf("reason set = %v, want %v", reasons, want)
				}
				for _, finding := range got.Findings {
					if finding.Reason == catalog.ReasonTLSVersionsTls12Accepted {
						wantOutcome := catalog.Warn
						if tc.scheme == catalog.SchemeSMTP {
							wantOutcome = catalog.Info
						}
						if finding.Outcome != wantOutcome {
							t.Fatalf("TLS 1.2 outcome = %s, want %s", finding.Outcome, wantOutcome)
						}
					}
				}
			})
		}
	}
	smtpSpec, _ := catalog.ReasonFor(catalog.ToolSMTPSTARTTLS, catalog.ReasonTLSVersionsTls12Accepted)
	imapSpec, _ := catalog.ReasonFor(catalog.ToolIMAPSTARTTLS, catalog.ReasonTLSVersionsTls12Accepted)
	tlsSpec, _ := catalog.ReasonFor(catalog.ToolTLS, catalog.ReasonTLSVersionsTls12Accepted)
	if smtpSpec.Outcomes[catalog.Pragmatic] != catalog.Info || smtpSpec.Notes[catalog.Pragmatic] == "" || smtpSpec.Notes[catalog.Pragmatic] == tlsSpec.Notes[catalog.Pragmatic] {
		t.Fatalf("SMTP TLS 1.2 variant missing profile outcome or note: %+v", smtpSpec)
	}
	if imapSpec.Outcomes[catalog.Pragmatic] != catalog.Warn || imapSpec.Notes[catalog.Pragmatic] != tlsSpec.Notes[catalog.Pragmatic] {
		t.Fatalf("IMAP TLS 1.2 profile differs from TLS: %+v", imapSpec)
	}
}

func TestMailNegativeAndDroppedUpgradeExitCodes(t *testing.T) {
	for _, tc := range []struct {
		scheme   catalog.Scheme
		protocol catalog.UpgradeProtocol
		tool     catalog.ToolID
		port     string
	}{
		{catalog.SchemeSMTP, catalog.UpgradeSMTP, catalog.ToolSMTPSTARTTLS, "25"},
		{catalog.SchemeIMAP, catalog.UpgradeIMAP, catalog.ToolIMAPSTARTTLS, "143"},
	} {
		t.Run(string(tc.scheme)+"/not-offered", func(t *testing.T) {
			noOffer := func(context.Context, starttls.Options) starttls.Observation {
				return starttls.Observation{Protocol: tc.protocol, Outcome: starttls.OfferNo, EHLOExtensions: []string{}, Capabilities: []string{}}
			}
			target := targetArg{raw: string(tc.scheme) + "://mail.example:" + tc.port, address: "mail.example:" + tc.port, name: "mail.example"}
			got := scanSTARTTLS(context.Background(), target, scanOptions{profile: catalog.Pragmatic}, tc.tool, noOffer)
			if len(got.Findings) != 1 || got.Findings[0].Reason != catalog.ReasonSTARTTLSOfferedNo || scanExitCode(report.Report{Targets: []report.Target{got}}, catalog.Fail) != 1 {
				t.Fatalf("no-offer result=%+v exit=%d", got, scanExitCode(report.Report{Targets: []report.Target{got}}, catalog.Fail))
			}
		})
		t.Run(string(tc.scheme)+"/dropped", func(t *testing.T) {
			dropped := func(context.Context, starttls.Options) starttls.Observation {
				return starttls.Observation{Protocol: tc.protocol, Outcome: starttls.OfferInconclusive, Offered: true, ErrorCode: codes.CodeTimeout, EHLOExtensions: []string{}, Capabilities: []string{}}
			}
			target := targetArg{raw: string(tc.scheme) + "://mail.example:" + tc.port, address: "mail.example:" + tc.port, name: "mail.example"}
			got := scanSTARTTLS(context.Background(), target, scanOptions{profile: catalog.Pragmatic}, tc.tool, dropped)
			if len(got.Findings) != 1 || got.Findings[0].Reason != catalog.ReasonSTARTTLSOfferedInconclusive || got.Verdict != catalog.Error || scanExitCode(report.Report{Targets: []report.Target{got}}, catalog.Fail) != 3 {
				t.Fatalf("dropped result=%+v exit=%d", got, scanExitCode(report.Report{Targets: []report.Target{got}}, catalog.Fail))
			}
		})
	}
}

func TestPreludeParseErrorDoesNotPassTargetOrGradeTLS(t *testing.T) {
	target := targetArg{raw: "ldap://directory.example:389", address: "directory.example:389", name: "directory.example"}
	badPrelude := func(context.Context, starttls.Options) starttls.Observation {
		return starttls.Observation{Protocol: catalog.UpgradeLDAP, Outcome: starttls.OfferInconclusive, ErrorCode: codes.CodeParseError, ErrorStage: codes.StagePrelude}
	}
	got := scanPreludeTarget(context.Background(), target, scanOptions{profile: catalog.Pragmatic}, catalog.ToolLDAPSTARTTLS, badPrelude)
	if got.Verdict != catalog.Error {
		t.Fatalf("capped prelude verdict = %q; want error", got.Verdict)
	}
	if got.Observations.TLS != nil || got.Observations.STARTTLS != nil {
		t.Fatalf("capped prelude retained TLS observation: %+v", got.Observations)
	}
	for _, finding := range got.Findings {
		if finding.Check != catalog.CheckSTARTTLSOffered {
			t.Fatalf("capped prelude emitted graded TLS finding: %+v", finding)
		}
	}
}

func TestPreludeFailureWithAcceptedBaselineKeepsWarnVerdict(t *testing.T) {
	baseTLS := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: "X25519MLKEM768"}, TLS12: &tlsprobe.Probe{Result: tlsprobe.Accepted}, Probes: []tlsprobe.Probe{}, HybridAccepted: []string{}, ClassicalAccepted: []string{}, Rejected: []string{}, Inconclusive: []tlsprobe.Probe{}}
	failedSession := func(context.Context, starttls.Options) starttls.Observation {
		return starttls.Observation{Protocol: catalog.UpgradeMySQL, Outcome: starttls.OfferYes, Offered: true, TLS: &baseTLS, ErrorCode: codes.CodeProtocol, ErrorStage: codes.StagePrelude}
	}
	target := targetArg{raw: "mysql://database.example:3306", address: "database.example:3306", name: "database.example"}
	got := scanPreludeTarget(context.Background(), target, scanOptions{profile: catalog.Pragmatic}, catalog.ToolMySQLTLS, failedSession)
	if got.Verdict != catalog.Warn || got.Observations.TLS == nil {
		t.Fatalf("partial MySQL result = %+v; want retained TLS evidence and warning verdict", got)
	}
}

func TestSTARTTLSNotOfferedReportRendersInEveryFormat(t *testing.T) {
	target := targetArg{raw: "smtp://mail.example:25", address: "mail.example:25", name: "mail.example"}
	noOffer := func(context.Context, starttls.Options) starttls.Observation {
		return starttls.Observation{Protocol: catalog.UpgradeSMTP, Outcome: starttls.OfferNo, Greeting: "220 ready", EHLOExtensions: []string{}}
	}
	observed := scanSTARTTLS(context.Background(), target, scanOptions{profile: catalog.Pragmatic}, catalog.ToolSMTPSTARTTLS, noOffer)
	r := report.New(catalog.Pragmatic, "test", "test")
	r.Targets = []report.Target{observed}
	r.Recount()
	var reportJSON bytes.Buffer
	if err := r.JSON(&reportJSON); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(reportJSON.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	observations := decoded["targets"].([]any)[0].(map[string]any)["observations"].(map[string]any)
	if _, exists := observations["starttls"]; exists {
		t.Fatalf("not-offered report retained typed-nil STARTTLS block: %#v", observations["starttls"])
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, reportJSON.Bytes(), 0600); err != nil {
		t.Fatal(err)
	}
	for _, format := range report.RenderFormats() {
		var out, stderr bytes.Buffer
		if code := render(string(ProgramPQCMap), []string{"--format", string(format), path}, &out, &stderr); code != 0 {
			t.Errorf("render %s exit=%d stderr=%s", format, code, stderr.String())
		}
	}
}

func TestScanTargetsStdinKeepsVirtualHostsWithSharedAddress(t *testing.T) {
	previous := stdin
	defer func() { stdin = previous }()
	targetFile := "sni=alpha.example tls://192.0.2.10:443\nsni=beta.example tls://192.0.2.10:443\n"
	fake := func(_ context.Context, target targetArg, _ scanOptions) report.Target {
		return report.Target{ID: target.raw, Tool: catalog.ToolTLS, Address: target.address, Name: target.name, Host: target.host, Source: target.source, Verdict: catalog.Pass, Findings: []report.Finding{}, Errors: []report.Error{}, Observations: report.Observations{}}
	}
	registry := map[catalog.Scheme]scannerEntry{catalog.SchemeTLS: {defaultPort: 443, fn: fake}}
	for _, format := range []report.Format{report.FormatPrometheus, report.FormatMarkdown} {
		verdictMetric := string(report.ScannerPQCMap) + "_target_verdict{"
		stdin = bytes.NewBufferString(targetFile)
		var out, stderr bytes.Buffer
		code := scanWithScanners(string(ProgramPQCMap), []string{"--targets", operatorStdinPath, "--format", string(format)}, &out, &stderr, registry)
		if code != 0 {
			t.Fatalf("scan %s exit=%d stderr=%q", format, code, stderr.String())
		}
		if !strings.Contains(out.String(), "alpha.example") || !strings.Contains(out.String(), "beta.example") {
			t.Fatalf("scan %s dropped an SNI target:\n%s", format, out.String())
		}
		if format == report.FormatPrometheus && strings.Count(out.String(), verdictMetric) != 8 {
			t.Fatalf("Prometheus verdict samples=%d, want 8", strings.Count(out.String(), verdictMetric))
		}
		if format == report.FormatMarkdown && strings.Count(out.String(), "tls&#58;//192.0.2.10:443") != 2 {
			t.Fatalf("Markdown target rows=%d, want 2", strings.Count(out.String(), "tls&#58;//192.0.2.10:443"))
		}
	}
}

func TestMailReportGoldens(t *testing.T) {
	for _, tc := range []struct {
		scheme   catalog.Scheme
		protocol catalog.UpgradeProtocol
		curves   []tls.CurveID
		scan     scanner
	}{
		{catalog.SchemeSMTP, catalog.UpgradeSMTP, []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521}, scanSMTP},
		{catalog.SchemeIMAP, catalog.UpgradeIMAP, []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384, tls.X25519, tls.CurveP256, tls.CurveP521}, scanIMAP},
	} {
		for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
			t.Run(string(tc.scheme)+"/"+string(profile), func(t *testing.T) {
				address, stop, sessions := startMailTLSFake(t, tc.protocol, tc.curves)
				defer stop()
				targetArg, err := parseTarget(string(tc.scheme)+"://"+address, "mail.example")
				if err != nil {
					t.Fatal(err)
				}
				target := tc.scan(context.Background(), targetArg, scanOptions{profile: profile, timeout: 3 * time.Second})
				if got := sessions(); got != 10 {
					t.Fatalf("mail prelude sessions=%d, want 10", got)
				}
				r := report.New(profile, version, string(commitDevelopment))
				r.Targets = []report.Target{target}
				r.Recount()
				var output bytes.Buffer
				if err := r.JSON(&output); err != nil {
					t.Fatal(err)
				}
				writeOrCompareIntegrationGolden(t, "integration-"+string(tc.scheme)+"-"+string(profile)+".json", output.Bytes())
			})
		}
	}
}

func startMailTLSFake(t *testing.T, protocol catalog.UpgradeProtocol, curves []tls.CurveID) (string, func(), func() int32) {
	t.Helper()
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{
		Certificates:     []tls.Certificate{integrationECDSACert(t)},
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: append([]tls.CurveID(nil), curves...),
	}
	var sessions atomic.Int32
	var handlers sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			connection, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			sessions.Add(1)
			handlers.Add(1)
			go func(connection net.Conn) {
				defer handlers.Done()
				serveMailTLSFake(connection, protocol, config.Clone())
			}(connection)
		}
	}()
	stop := func() {
		_ = listener.Close()
		<-acceptDone
		handlers.Wait()
	}
	return listener.Addr().String(), stop, sessions.Load
}

func serveMailTLSFake(connection net.Conn, protocol catalog.UpgradeProtocol, config *tls.Config) {
	defer connection.Close()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	reader := bufio.NewReaderSize(connection, 1024)
	if protocol == catalog.UpgradeSMTP {
		_, _ = connection.Write([]byte("220 mail.example ESMTP ready\r\n"))
		if _, err := reader.ReadString('\n'); err != nil {
			return
		}
		_, _ = connection.Write([]byte("250-mail.example\r\n250-STARTTLS\r\n250 HELP\r\n"))
		command, err := reader.ReadString('\n')
		if err != nil || command != string(testSMTPStartTLSCommand) {
			return
		}
		_, _ = connection.Write([]byte("220 begin TLS\r\n"))
		_ = tls.Server(connection, config).Handshake()
		return
	}
	_, _ = connection.Write([]byte("* OK mail.example ready\r\n"))
	if _, err := reader.ReadString('\n'); err != nil {
		return
	}
	_, _ = connection.Write([]byte("* CAPABILITY IMAP4rev1 STARTTLS\r\na001 OK capabilities complete\r\n"))
	command, err := reader.ReadString('\n')
	if err != nil || command != "a002 STARTTLS\r\n" {
		return
	}
	_, _ = connection.Write([]byte("a002 OK begin TLS\r\n"))
	_ = tls.Server(connection, config).Handshake()
}
