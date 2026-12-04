// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

func TestScanCLIExactReasonsByProfile(t *testing.T) {
	cert := integrationECDSACert(t)
	caddy := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768, tls.X25519, tls.CurveP256,
		},
	}
	caddyReasons := map[catalog.Reason]catalog.Outcome{
		"tls.groups.default_hybrid":           catalog.Pass,
		"tls.groups.classical_accepted_alone": catalog.Warn,
		"tls.groups.no_interim_fallback":      catalog.Info,
		"tls.versions.tls12_accepted":         catalog.Warn,
		"tls.certificate.key_p256":            catalog.Warn,
	}
	classicalReasons := map[catalog.Reason]catalog.Outcome{
		"tls.groups.default_classical_pq_available": catalog.Warn,
		"tls.groups.classical_accepted_alone":       catalog.Warn,
		"tls.groups.p384_accepted_alone":            catalog.Info,
		"tls.groups.p521_accepted_alone":            catalog.Info,
		"tls.versions.tls12_accepted":               catalog.Warn,
		"tls.certificate.key_p256":                  catalog.Warn,
	}
	rsaReasons := map[catalog.Reason]catalog.Outcome{
		"tls.groups.default_hybrid":            catalog.Pass,
		"tls.groups.no_interim_fallback":       catalog.Info,
		"tls.groups.pq_only":                   catalog.Pass,
		"tls.versions.tls13_only":              catalog.Pass,
		"tls.certificate.key_rsa_2048_to_3071": catalog.Warn,
	}
	cases := []struct {
		name, profile string
		config        *tls.Config
		reasons       map[catalog.Reason]catalog.Outcome
		verdict       catalog.Outcome
		exit          int
	}{
		{"caddy-pragmatic", "pragmatic", caddy, caddyReasons, catalog.Warn, 0},
		{"caddy-cnsa", "cnsa", caddy, mapOutcomes(caddyReasons, map[catalog.Reason]catalog.Outcome{
			"tls.groups.default_hybrid": catalog.Warn, "tls.groups.classical_accepted_alone": catalog.Fail,
			"tls.groups.no_interim_fallback": catalog.Warn, "tls.certificate.key_p256": catalog.Fail,
		}), catalog.Fail, 1},
		{"classical-preferred-pragmatic", "pragmatic", classicalPreferredConfig(cert), classicalReasons, catalog.Warn, 0},
		{"classical-preferred-cnsa", "cnsa", classicalPreferredConfig(cert), mapOutcomes(classicalReasons, map[catalog.Reason]catalog.Outcome{
			"tls.groups.default_classical_pq_available": catalog.Fail, "tls.groups.classical_accepted_alone": catalog.Fail,
			"tls.groups.p521_accepted_alone": catalog.Warn, "tls.certificate.key_p256": catalog.Fail,
		}), catalog.Fail, 1},
		{"tls13-rsa-pragmatic", "pragmatic", tls13RSAConfig(t), rsaReasons, catalog.Warn, 0},
		{"tls13-rsa-cnsa", "cnsa", tls13RSAConfig(t), mapOutcomes(rsaReasons, map[catalog.Reason]catalog.Outcome{
			"tls.groups.default_hybrid": catalog.Warn, "tls.groups.no_interim_fallback": catalog.Warn,
			"tls.certificate.key_rsa_2048_to_3071": catalog.Fail,
		}), catalog.Fail, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			address, stop := tlsListener(t, tc.config)
			defer stop()
			code, got, output := runFakeScan(t, tc.profile, "tls://"+address, "example.org")
			assertScan(t, got, tc.reasons, tc.verdict, tc.exit, code)
			writeOrCompareIntegrationGolden(t, "integration-"+tc.name+".json", output)
		})
	}
}

func TestCaddyLikeTextReportFromInProcessFake(t *testing.T) {
	address, stop := tlsListener(t, &tls.Config{
		Certificates: []tls.Certificate{integrationECDSACert(t)},
		MinVersion:   tls.VersionTLS12,
		MaxVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768, tls.X25519, tls.CurveP256,
		},
	})
	defer stop()
	for _, tc := range []struct {
		profile string
		want    string
	}{
		{"pragmatic", `tls://caddy.example:443  WARN
  warn  tls.certificate.key_p256  Leaf uses ECDSA P-256 [cnsa: fail]
                                  issuer CN: "example.org"
  warn  tls.groups.classical_accepted_alone  X25519 or P-256 accepted alone [cnsa: fail]
                                             accepted alone: X25519, P-256
  warn  tls.versions.tls12_accepted  TLS 1.2 accepted
  pass  tls.groups.default_hybrid  Post-quantum hybrid selected
                                   selected: X25519MLKEM768
  info  tls.groups.no_interim_fallback  P-384 and P-521 both rejected alone
                                        P-384: rejected, P-521: rejected
Run "pqgrade explain <reason>" for what it means and how to fix it.
Summary: 1 target, 0 pass, 1 warn, 0 fail, 0 error
`},
		{"cnsa", `tls://caddy.example:443  FAIL
  fail  tls.certificate.key_p256  Leaf uses ECDSA P-256
                                  issuer CN: "example.org"
                                  advisory-1: PP-26-4956 action 1 flags curves other than
                                  P-384/P-521, including P-256
  fail  tls.groups.classical_accepted_alone  X25519 or P-256 accepted alone
                                             accepted alone: X25519, P-256
                                             advisory-2: Advisory action 2: remove weaker curves;
                                             X25519 and P-256 are not CNSA-approved
  warn  tls.groups.default_hybrid  Post-quantum hybrid selected
                                   selected: X25519MLKEM768
                                   cnsa-2.0: CNSA 2.0 requires ML-KEM-1024; X25519MLKEM768 uses
                                   ML-KEM-768
  warn  tls.groups.no_interim_fallback  P-384 and P-521 both rejected alone
                                        P-384: rejected, P-521: rejected
                                        cnsa-1.0: CNSA 1.0: No fallback; Table II specifies P-384,
                                        rejected alone
  warn  tls.versions.tls12_accepted  TLS 1.2 accepted
Run "pqgrade explain <reason>" for what it means and how to fix it.
Summary: 1 target, 0 pass, 0 warn, 1 fail, 0 error
`},
	} {
		_, got, _ := runFakeScan(t, tc.profile, "tls://"+address, "")
		got.Targets[0].ID = "tls://caddy.example:443"
		got.Targets[0].Address = "caddy.example:443"
		got.Targets[0].Name = "caddy.example"
		var rendered strings.Builder
		if err := got.Text(&rendered); err != nil {
			t.Fatal(err)
		}
		text := rendered.String()
		if text != tc.want {
			t.Errorf("%s Caddy-like report mismatch\n--- got ---\n%s--- want ---\n%s", tc.profile, text, tc.want)
		}
		for _, line := range strings.Split(strings.TrimSuffix(text, "\n"), "\n") {
			if len(line) > 100 {
				t.Errorf("%s line width %d > 100: %s", tc.profile, len(line), line)
			}
		}
		if strings.Contains(text, "Leaf uses ECDSA P-256; leaf key: ECDSA P-256") {
			t.Errorf("%s repeats key_p256 summary in evidence: %s", tc.profile, text)
		}
	}
}

func TestScanCLIFleetSSHReasonSetByProfile(t *testing.T) {
	kexNames := "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256"
	hostNames := "rsa-sha2-512,rsa-sha2-256,ssh-ed25519"
	packet := makeKEXINIT(kexNames, hostNames)
	wantReasons := []string{
		"ssh.kex.no_pq_kex_offered", "ssh.kex.weak_curve_kex_offered",
		"ssh.kex.ffdh_3072_or_more_offered", "ssh.kex.dh_gex_offered",
		"ssh.hostkeys.no_pq_hostkey_offered", "ssh.hostkeys.ed25519_offered",
		"ssh.hostkeys.rsa_offered", "ssh.version.openssh_10_6_or_later",
	}
	for _, profile := range []string{"pragmatic", "cnsa"} {
		t.Run(profile, func(t *testing.T) {
			address, stop := sshListener(t, "SSH-2.0-OpenSSH_10.6p2", packet)
			defer stop()
			code, got, output := runFakeScan(t, profile, "ssh://"+address, "")
			assertScanReasons(t, got, wantReasons, catalog.Fail, 1, code)
			writeOrCompareIntegrationGolden(t, "integration-ssh-fleet-"+profile+".json", output)
		})
	}
}

func TestHostileSSHTextPreservesFindings(t *testing.T) {
	kexNames := "curve25519-sha256,diffie-hellman-group16-sha512,diffie-hellman-group-exchange-sha256"
	hostNames := "rsa-sha2-512,ssh-ed25519"
	cleanPacket := makeKEXINIT(kexNames, hostNames)
	hostileBanner := "SSH-2.0-OpenSSH_10.6p2\x1b[31m" + strings.Repeat("x-", 1000)
	hostileKEX := kexNames + "," + strings.Repeat("-", 100<<10)
	hostilePacket := makeKEXINIT(hostileKEX, hostNames)
	cleanAddress, stopClean := sshListener(t, "SSH-2.0-OpenSSH_10.6p2", cleanPacket)
	defer stopClean()
	hostileAddress, stopHostile := sshListener(t, hostileBanner, hostilePacket)
	defer stopHostile()
	cleanCode, clean, cleanOutput := runFakeScan(t, "pragmatic", "ssh://"+cleanAddress, "")
	hostileCode, hostile, output := runFakeScan(t, "pragmatic", "ssh://"+hostileAddress, "")
	if cleanCode != hostileCode {
		t.Fatalf("clean exit %d, hostile exit %d", cleanCode, hostileCode)
	}
	if !reflect.DeepEqual(reasonOutcomes(clean.Targets[0]), reasonOutcomes(hostile.Targets[0])) {
		t.Fatalf("hostile findings changed: clean=%v hostile=%v", reasonOutcomes(clean.Targets[0]), reasonOutcomes(hostile.Targets[0]))
	}
	writeOrCompareIntegrationGolden(t, "integration-ssh-clean.json", cleanOutput)
	if got := hostile.Targets[0].Observations.SSH.(map[string]any)["banner"].(string); len(got) > 255 || strings.ContainsAny(got, "\x1b\r\n") {
		t.Fatalf("hostile banner escaped sanitization: %q", got)
	}
	writeOrCompareIntegrationGolden(t, "integration-ssh-hostile.json", output)
}

func TestBaselineFailureThroughScanCLI(t *testing.T) {
	address, stop := closeTLSListener(t)
	defer stop()
	code, got, output := runFakeScan(t, "pragmatic", "tls://"+address, "example.org")
	if code != 3 || len(got.Targets) != 1 || got.Targets[0].Verdict != catalog.Error || len(got.Targets[0].Findings) != 0 || len(got.Targets[0].Errors) != 1 {
		t.Fatalf("exit=%d report=%+v", code, got.Targets)
	}
	writeOrCompareIntegrationGolden(t, "integration-baseline-error.json", output)
}

func TestScanCLIPanicReturnsInternalExit(t *testing.T) {
	address, stop := tlsListener(t, &tls.Config{Certificates: []tls.Certificate{integrationECDSACert(t)}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13})
	defer stop()
	check, ok := catalog.CheckByID("tls.groups")
	if !ok {
		t.Fatal("TLS groups check missing")
	}
	catalog.BindRunner("tls.groups", func(catalog.Observations) []catalog.Finding { panic("synthetic check panic") })
	defer catalog.BindRunner("tls.groups", check.Run)
	code, got, _ := runFakeScan(t, "pragmatic", "tls://"+address, "example.org")
	if code != 4 || len(got.Targets) != 1 || got.Targets[0].Verdict != catalog.Error || len(got.Targets[0].Errors) != 1 || got.Targets[0].Errors[0].Stage != "internal" || got.Targets[0].Errors[0].Code != "protocol" {
		t.Fatalf("panic exit=%d report=%+v", code, got.Targets)
	}
}

func runFakeScan(t *testing.T, profile, target, sni string) (int, report.Report, []byte) {
	t.Helper()
	args := []string{"scan", "--format", "json", "--profile", profile, "--timeout=2s", "--min-interval=0"}
	if sni != "" {
		args = append(args, "--sni", sni)
	}
	args = append(args, target)
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	if errOut.Len() != 0 {
		t.Fatalf("scan stderr: %s", errOut.String())
	}
	var result report.Report
	if err := json.Unmarshal(out.Bytes(), &result); err != nil {
		t.Fatalf("scan JSON: %v\n%s", err, out.String())
	}
	return code, result, out.Bytes()
}

func assertScan(t *testing.T, got report.Report, want map[catalog.Reason]catalog.Outcome, verdict catalog.Outcome, wantCode, gotCode int) {
	t.Helper()
	if gotCode != wantCode {
		t.Fatalf("exit code %d, want %d", gotCode, wantCode)
	}
	if len(got.Targets) != 1 {
		t.Fatalf("target count %d", len(got.Targets))
	}
	if got.Targets[0].Verdict != verdict {
		t.Fatalf("verdict %s, want %s", got.Targets[0].Verdict, verdict)
	}
	actual := map[catalog.Reason]catalog.Outcome{}
	for _, finding := range got.Targets[0].Findings {
		actual[finding.Reason] = finding.Outcome
	}
	if !reflect.DeepEqual(actual, want) {
		t.Fatalf("reason/outcome set = %v, want %v", actual, want)
	}
}

func assertScanReasons(t *testing.T, got report.Report, want []string, verdict catalog.Outcome, wantCode, gotCode int) {
	t.Helper()
	if gotCode != wantCode {
		t.Fatalf("exit code %d, want %d", gotCode, wantCode)
	}
	if len(got.Targets) != 1 {
		t.Fatalf("target count %d", len(got.Targets))
	}
	if got.Targets[0].Verdict != verdict {
		t.Fatalf("verdict %s, want %s", got.Targets[0].Verdict, verdict)
	}
	actual := make([]string, 0, len(got.Targets[0].Findings))
	for _, finding := range got.Targets[0].Findings {
		actual = append(actual, string(finding.Reason))
	}
	sort.Strings(actual)
	sort.Strings(want)
	if !reflect.DeepEqual(actual, want) {
		t.Fatalf("reason set = %v, want %v", actual, want)
	}
}

func reasonOutcomes(target report.Target) map[catalog.Reason]catalog.Outcome {
	out := map[catalog.Reason]catalog.Outcome{}
	for _, finding := range target.Findings {
		out[finding.Reason] = finding.Outcome
	}
	return out
}

func mapOutcomes(base, overrides map[catalog.Reason]catalog.Outcome) map[catalog.Reason]catalog.Outcome {
	out := make(map[catalog.Reason]catalog.Outcome, len(base))
	for reason, outcome := range base {
		out[reason] = outcome
	}
	for reason, outcome := range overrides {
		out[reason] = outcome
	}
	return out
}

func writeOrCompareIntegrationGolden(t *testing.T, name string, output []byte) {
	t.Helper()
	actual := normalizeGolden(output)
	path := filepath.Join("..", "..", "testdata", "golden", name)
	if *updateGolden {
		if err := os.WriteFile(path, actual, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	expected, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	expected = normalizeGolden(expected)
	if !bytes.Equal(actual, expected) {
		t.Fatalf("normalized CLI output differs from %s; run go test -update", path)
	}
}

func tlsListener(t *testing.T, config *tls.Config) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var handlers sync.WaitGroup
	acceptDone := make(chan struct{})
	go func() {
		defer close(acceptDone)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			handlers.Add(1)
			go func(conn net.Conn) {
				defer handlers.Done()
				defer conn.Close()
				_ = tls.Server(conn, config.Clone()).Handshake()
			}(conn)
		}
	}()
	return listener.Addr().String(), func() { _ = listener.Close(); <-acceptDone; handlers.Wait() }
}

func closeTLSListener(t *testing.T) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()
	return listener.Addr().String(), func() { _ = listener.Close(); <-done }
}

func integrationECDSACert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42), Subject: pkix.Name{CommonName: "example.org"}, DNSNames: []string{"example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func classicalPreferredConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		tls13 := false
		for _, version := range hello.SupportedVersions {
			if version == tls.VersionTLS13 {
				tls13 = true
			}
		}
		curves := []tls.CurveID{tls.X25519}
		minVersion, maxVersion := uint16(tls.VersionTLS12), uint16(tls.VersionTLS12)
		if tls13 {
			minVersion, maxVersion = tls.VersionTLS13, tls.VersionTLS13
			if len(hello.SupportedCurves) == 1 {
				curves = []tls.CurveID{hello.SupportedCurves[0]}
			}
		}
		return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: minVersion, MaxVersion: maxVersion, CurvePreferences: curves}, nil
	}}
}

func tls13RSAConfig(t *testing.T) *tls.Config {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(43), Subject: pkix.Name{CommonName: "example.org"}, DNSNames: []string{"example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
}

func sshListener(t *testing.T, banner string, kexPacket []byte) (string, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = reader.ReadString('\n')
		_, _ = io.WriteString(conn, banner+"\r\n")
		_, _ = conn.Write(kexPacket)
	}()
	return listener.Addr().String(), func() { _ = listener.Close(); <-done }
}

func makeKEXINIT(kexNames, hostNames string) []byte {
	payload := []byte{20}
	payload = append(payload, make([]byte, 16)...)
	lists := []string{kexNames, hostNames, "aes256-ctr", "aes256-ctr", "hmac-sha2-512", "hmac-sha2-512", "none", "none", "", ""}
	for _, name := range lists {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(name)))
		payload = append(payload, size[:]...)
		payload = append(payload, name...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	padding := 4
	for (5+len(payload)+padding)%8 != 0 {
		padding++
	}
	packetLength := len(payload) + padding + 1
	wire := make([]byte, 4, 4+packetLength)
	binary.BigEndian.PutUint32(wire, uint32(packetLength))
	wire = append(wire, byte(padding))
	wire = append(wire, payload...)
	wire = append(wire, make([]byte, padding)...)
	return wire
}
