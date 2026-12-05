// SPDX-License-Identifier: Apache-2.0
package cli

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
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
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
		catalog.ReasonTLSGroupsDefaultHybrid:          catalog.Pass,
		catalog.ReasonTLSGroupsClassicalAcceptedAlone: catalog.Warn,
		catalog.ReasonTLSGroupsNoInterimFallback:      catalog.Info,
		catalog.ReasonTLSVersionsTls12Accepted:        catalog.Warn,
		catalog.ReasonTLSCertificateKeyP256:           catalog.Warn,
	}
	classicalReasons := map[catalog.Reason]catalog.Outcome{
		catalog.ReasonTLSGroupsDefaultClassicalPQAvailable: catalog.Warn,
		catalog.ReasonTLSGroupsClassicalAcceptedAlone:      catalog.Warn,
		catalog.ReasonTLSGroupsP384AcceptedAlone:           catalog.Info,
		catalog.ReasonTLSGroupsP521AcceptedAlone:           catalog.Info,
		catalog.ReasonTLSVersionsTls12Accepted:             catalog.Warn,
		catalog.ReasonTLSCertificateKeyP256:                catalog.Warn,
	}
	rsaReasons := map[catalog.Reason]catalog.Outcome{
		catalog.ReasonTLSGroupsDefaultHybrid:         catalog.Pass,
		catalog.ReasonTLSGroupsNoInterimFallback:     catalog.Info,
		catalog.ReasonTLSGroupsPQOnly:                catalog.Pass,
		catalog.ReasonTLSVersionsTls13Only:           catalog.Pass,
		catalog.ReasonTLSCertificateKeyRSA2048To3071: catalog.Warn,
	}
	cases := []struct {
		name    string
		profile catalog.Profile
		config  *tls.Config
		reasons map[catalog.Reason]catalog.Outcome
		verdict catalog.Outcome
		exit    int
	}{
		{"caddy-pragmatic", catalog.Pragmatic, caddy, caddyReasons, catalog.Warn, 0},
		{"caddy-cnsa", catalog.CNSA, caddy, mapOutcomes(caddyReasons, map[catalog.Reason]catalog.Outcome{
			catalog.ReasonTLSGroupsDefaultHybrid: catalog.Warn, catalog.ReasonTLSGroupsClassicalAcceptedAlone: catalog.Fail,
			catalog.ReasonTLSGroupsNoInterimFallback: catalog.Warn, catalog.ReasonTLSCertificateKeyP256: catalog.Fail,
		}), catalog.Fail, 1},
		{"classical-preferred-pragmatic", catalog.Pragmatic, classicalPreferredConfig(cert), classicalReasons, catalog.Warn, 0},
		{"classical-preferred-cnsa", catalog.CNSA, classicalPreferredConfig(cert), mapOutcomes(classicalReasons, map[catalog.Reason]catalog.Outcome{
			catalog.ReasonTLSGroupsDefaultClassicalPQAvailable: catalog.Fail, catalog.ReasonTLSGroupsClassicalAcceptedAlone: catalog.Fail,
			catalog.ReasonTLSGroupsP521AcceptedAlone: catalog.Warn, catalog.ReasonTLSCertificateKeyP256: catalog.Fail,
		}), catalog.Fail, 1},
		{"tls13-rsa-pragmatic", catalog.Pragmatic, tls13RSAConfig(t), rsaReasons, catalog.Warn, 0},
		{"tls13-rsa-cnsa", catalog.CNSA, tls13RSAConfig(t), mapOutcomes(rsaReasons, map[catalog.Reason]catalog.Outcome{
			catalog.ReasonTLSGroupsDefaultHybrid: catalog.Warn, catalog.ReasonTLSGroupsNoInterimFallback: catalog.Warn,
			catalog.ReasonTLSCertificateKeyRSA2048To3071: catalog.Fail,
		}), catalog.Fail, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			address, stop := tlsListener(t, tc.config)
			defer stop()
			code, got, output := runFakeScan(t, tc.profile, string(catalog.SchemeTLS)+"://"+address, "example.org")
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
		profile catalog.Profile
		want    string
	}{
		{catalog.Pragmatic, `{{scheme}}://caddy.example:443  WARN
  {{outcome.warn}}  {{reason.tls.certificate.key_p256}}  Leaf uses ECDSA P-256 [{{profile.cnsa}}: {{outcome.fail}}]
                                  issuer CN: "example.org"
  {{outcome.warn}}  {{reason.tls.groups.classical_accepted_alone}}  X25519 or P-256 accepted alone [{{profile.cnsa}}: {{outcome.fail}}]
                                             accepted alone: X25519, P-256
  {{outcome.warn}}  {{reason.tls.versions.tls12_accepted}}  TLS 1.2 accepted
  {{outcome.pass}}  {{reason.tls.groups.default_hybrid}}  Post-quantum hybrid selected
                                   selected: X25519MLKEM768
  {{outcome.info}}  {{reason.tls.groups.no_interim_fallback}}  P-384 and P-521 both rejected alone
                                        P-384: rejected, P-521: rejected
Run "pqgrade explain <reason>" for what it means and how to fix it.
Summary: 1 target, 0 pass, 1 warn, 0 fail, 0 error
`},
		{catalog.CNSA, `{{scheme}}://caddy.example:443  FAIL
  {{outcome.fail}}  {{reason.tls.certificate.key_p256}}  Leaf uses ECDSA P-256
                                  issuer CN: "example.org"
                                  PP-26-4956 action 1 flags curves other than P-384/P-521, including
                                  P-256
  {{outcome.fail}}  {{reason.tls.groups.classical_accepted_alone}}  X25519 or P-256 accepted alone
                                             accepted alone: X25519, P-256
                                             PP-26-4956 action 2: remove weaker curves; X25519 and
                                             P-256 are not CNSA-approved
  {{outcome.warn}}  {{reason.tls.groups.default_hybrid}}  Post-quantum hybrid selected
                                   selected: X25519MLKEM768
                                   CNSA 2.0 specifies ML-KEM-1024; the selected hybrid uses
                                   ML-KEM-768
  {{outcome.warn}}  {{reason.tls.groups.no_interim_fallback}}  P-384 and P-521 both rejected alone
                                        P-384: rejected, P-521: rejected
                                        CNSA 1.0 Table II specifies P-384; P-384 and P-521 both
                                        rejected alone
  {{outcome.warn}}  {{reason.tls.versions.tls12_accepted}}  TLS 1.2 accepted
Run "pqgrade explain <reason>" for what it means and how to fix it.
Summary: 1 target, 0 pass, 0 warn, 1 fail, 0 error
`},
	} {
		_, got, _ := runFakeScan(t, tc.profile, string(catalog.SchemeTLS)+"://"+address, "")
		got.Targets[0].ID = string(catalog.SchemeTLS) + "://caddy.example:443"
		got.Targets[0].Address = "caddy.example:443"
		got.Targets[0].Name = "caddy.example"
		var rendered strings.Builder
		if err := got.Text(&rendered); err != nil {
			t.Fatal(err)
		}
		text := rendered.String()
		want := renderClosedSetSnapshot(tc.want)
		if text != want {
			t.Errorf("%s Caddy-like report mismatch\n--- got ---\n%s--- want ---\n%s", tc.profile, text, want)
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
	wantReasons := []catalog.Reason{
		catalog.ReasonSSHKEXNoPQKEXOffered, catalog.ReasonSSHKEXWeakCurveKEXOffered,
		catalog.ReasonSSHKEXFFDH3072OrMoreOffered, catalog.ReasonSSHKEXDHGexOffered,
		catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysEd25519Offered,
		catalog.ReasonSSHHostkeysRSAOffered, catalog.ReasonSSHVersionOpenSSH106OrLater,
	}
	for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
		t.Run(string(profile), func(t *testing.T) {
			address, stop := sshListener(t, "SSH-2.0-OpenSSH_10.6p2", packet)
			defer stop()
			code, got, output := runFakeScan(t, profile, string(catalog.SchemeSSH)+"://"+address, "")
			assertScanReasons(t, got, wantReasons, catalog.Fail, 1, code)
			writeOrCompareIntegrationGolden(t, "integration-ssh-fleet-"+string(profile)+".json", output)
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
	cleanCode, clean, cleanOutput := runFakeScan(t, catalog.Pragmatic, string(catalog.SchemeSSH)+"://"+cleanAddress, "")
	hostileCode, hostile, output := runFakeScan(t, catalog.Pragmatic, string(catalog.SchemeSSH)+"://"+hostileAddress, "")
	if cleanCode != hostileCode {
		t.Fatalf("clean exit %d, hostile exit %d", cleanCode, hostileCode)
	}
	if !reflect.DeepEqual(reasonOutcomes(clean.Targets[0]), reasonOutcomes(hostile.Targets[0])) {
		t.Fatalf("hostile findings changed: clean=%v hostile=%v", reasonOutcomes(clean.Targets[0]), reasonOutcomes(hostile.Targets[0]))
	}
	writeOrCompareIntegrationGolden(t, "integration-ssh-clean.json", cleanOutput)
	if got := hostile.Targets[0].Observations.SSH.(map[string]any)[string(catalog.EvidenceBanner)].(string); len(got) > 255 || strings.ContainsAny(got, "\x1b\r\n") {
		t.Fatalf("hostile banner escaped sanitization: %q", got)
	}
	writeOrCompareIntegrationGolden(t, "integration-ssh-hostile.json", output)
}

func TestBaselineFailureThroughScanCLI(t *testing.T) {
	address, stop := closeTLSListener(t)
	defer stop()
	code, got, output := runFakeScan(t, catalog.Pragmatic, string(catalog.SchemeTLS)+"://"+address, "example.org")
	if code != 3 || len(got.Targets) != 1 || got.Targets[0].Verdict != catalog.Error || len(got.Targets[0].Findings) != 0 || len(got.Targets[0].Errors) != 1 {
		t.Fatalf("exit=%d report=%+v", code, got.Targets)
	}
	writeOrCompareIntegrationGolden(t, "integration-baseline-error.json", output)
}

func renderClosedSetSnapshot(value string) string {
	return strings.NewReplacer(
		"{{scheme}}", string(catalog.SchemeTLS),
		"{{profile.cnsa}}", string(catalog.CNSA),
		"{{outcome.pass}}", string(catalog.Pass),
		"{{outcome.warn}}", string(catalog.Warn),
		"{{outcome.fail}}", string(catalog.Fail),
		"{{outcome.info}}", string(catalog.Info),
		"{{reason.tls.certificate.key_p256}}", string(catalog.ReasonTLSCertificateKeyP256),
		"{{reason.tls.groups.classical_accepted_alone}}", string(catalog.ReasonTLSGroupsClassicalAcceptedAlone),
		"{{reason.tls.versions.tls12_accepted}}", string(catalog.ReasonTLSVersionsTls12Accepted),
		"{{reason.tls.groups.default_hybrid}}", string(catalog.ReasonTLSGroupsDefaultHybrid),
		"{{reason.tls.groups.no_interim_fallback}}", string(catalog.ReasonTLSGroupsNoInterimFallback),
	).Replace(value)
}

func TestScanCLIPanicReturnsInternalExit(t *testing.T) {
	address, stop := tlsListener(t, &tls.Config{Certificates: []tls.Certificate{integrationECDSACert(t)}, MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13})
	defer stop()
	check, ok := catalog.CheckByID(catalog.CheckTLSGroups)
	if !ok {
		t.Fatal("TLS groups check missing")
	}
	catalog.BindRunner(catalog.CheckTLSGroups, func(catalog.Observations) []catalog.Finding { panic("synthetic check panic") })
	defer catalog.BindRunner(catalog.CheckTLSGroups, check.Run)
	code, got, _ := runFakeScan(t, catalog.Pragmatic, string(catalog.SchemeTLS)+"://"+address, "example.org")
	if code != 4 || len(got.Targets) != 1 || got.Targets[0].Verdict != catalog.Error || len(got.Targets[0].Errors) != 1 || got.Targets[0].Errors[0].Stage != codes.StageInternal || got.Targets[0].Errors[0].Code != codes.CodeProtocol {
		t.Fatalf("panic exit=%d report=%+v", code, got.Targets)
	}
}

func runFakeScan(t *testing.T, profile catalog.Profile, target, sni string) (int, report.Report, []byte) {
	t.Helper()
	args := []string{string(CommandScan), "--" + string(FlagFormat), string(FormatJSON), "--" + string(FlagProfile), string(profile), "--" + string(FlagTimeout) + "=2s", "--" + string(FlagMinInterval) + "=0"}
	if sni != "" {
		args = append(args, "--"+string(FlagSNI), sni)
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

func assertScanReasons(t *testing.T, got report.Report, want []catalog.Reason, verdict catalog.Outcome, wantCode, gotCode int) {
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
	actual := make([]catalog.Reason, 0, len(got.Targets[0].Findings))
	for _, finding := range got.Targets[0].Findings {
		actual = append(actual, finding.Reason)
	}
	sort.Slice(actual, func(i, j int) bool { return actual[i] < actual[j] })
	sort.Slice(want, func(i, j int) bool { return want[i] < want[j] })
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
	path := filepath.Join("..", "testdata", "golden", name)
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
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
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
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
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
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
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
