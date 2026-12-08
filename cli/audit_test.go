// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/local"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/gnupg"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/wireguard"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type fakeExec struct {
	mu    sync.Mutex
	out   []byte
	calls []string
}

func (e *fakeExec) Available(p local.Program) bool { return p == local.ProgramGPG }

func (e *fakeExec) Trusted(local.Program) error { return nil }

func (e *fakeExec) Run(_ context.Context, p local.Program, args []string) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, p.String()+" "+strings.Join(args, " "))
	return append([]byte(nil), e.out...), nil
}

func writeFixture(t *testing.T, base string, files map[string]string) {
	t.Helper()
	for p, content := range files {
		if err := os.MkdirAll(filepath.Dir(base+p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(base+p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func fixtureBase(t *testing.T) string {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return base
}

func testAuditDeps(base string, euid int, ex *fakeExec) auditDeps {
	return auditDeps{
		privilege: testPrivilege{euid: euid},
		files:     fixtureFiles{base: base},
		openDir: func(p string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
			ff := fixtureFiles{base: base}
			return discover.OpenDirChainUnderRoots(base+p, ff.roots(roots))
		},
		exec:         ex,
		runners:      local.Runners,
		validateRoot: func(dir string) (string, error) { return dir, nil },
		abs:          filepath.Abs,
		getenv:       func(string) string { return "" },
		lookupHome:   func(int) (string, error) { return "/home/alice", nil },
	}
}

func runAuditCLI(t *testing.T, args []string, deps auditDeps) (int, report.Report, []byte, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runAudit(string(ProgramPQCMap), args, &out, &errOut, deps)
	var r report.Report
	if out.Len() > 0 && strings.HasPrefix(strings.TrimSpace(out.String()), "{") {
		if err := json.Unmarshal(out.Bytes(), &r); err != nil {
			t.Fatalf("report JSON: %v\n%s", err, out.String())
		}
	}
	return code, r, out.Bytes(), errOut.String()
}

func auditPSK(fill byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, 32))
}

const auditSSHDConfig = "# managed\nInclude /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms curve25519-sha256\nMatch User backup\n\tHostKeyAlgorithms ssh-ed25519\n"

// colonRecord builds one gpg --with-colons record with 20 fields.
func colonRecord(fields map[int]string) string {
	f := make([]string, 20)
	for i, v := range fields {
		f[i-1] = v
	}
	return strings.Join(f, ":") + "\n"
}

var auditGnuPGColons = colonRecord(map[int]string{1: string(gnupg.RecordPublicKey), 2: "u", 3: "3072", 4: "1", 5: "0000000000000001", 6: "1700000000", 12: "scESC"}) +
	"uid:u::::1700000000::::Alice Example <alice@example.org>::::::::::\n" +
	colonRecord(map[int]string{1: string(gnupg.RecordSubkey), 2: "u", 3: "768", 4: "8", 5: "0000000000000002", 6: "1700000000", 7: "1900000000", 12: "e", 17: "ky768_cv25519"}) +
	colonRecord(map[int]string{1: string(gnupg.RecordSubkey), 2: "u", 3: "255", 4: "18", 5: "0000000000000003", 6: "1700000000", 7: "1900000000", 12: "e", 17: string(gnupg.CurveCv25519)})

func selfSignedP384(t *testing.T) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "example.org"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestAuditGoldens(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local audits are Linux-only")
	}
	for _, tc := range []struct {
		golden string
		args   []string
		euid   int
		files  map[string]string
		code   int
	}{
		{"audit-sshd-config.json", []string{string(catalog.ToolSSHDConfig)}, 1000, map[string]string{
			"/etc/ssh/sshd_config":              auditSSHDConfig,
			"/etc/ssh/sshd_config.d/10-pq.conf": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
			"/etc/ssh/ssh_host_ed25519_key.pub": "ssh-ed25519 AAAA host\n",
			"/etc/ssh/ssh_host_ecdsa_key.pub":   "ecdsa-sha2-nistp256 AAAA host\n",
			"/var/lib/dpkg/status":              "Package: openssh-server\nStatus: install ok installed\nVersion: 1:10.0p1-1\n\n",
		}, 0},
		{"audit-wireguard-config.json", []string{string(catalog.ToolWireGuardConfig)}, 0, map[string]string{
			"/etc/wireguard/wg0.conf": "[Interface]\nPrivateKey = " + auditPSK(1) + "\n\n[Peer]\nPublicKey = " + auditPSK(2) + "\nPresharedKey = " + auditPSK(3) + "\n\n[Peer]\nPublicKey = " + auditPSK(4) + "\n",
			"/etc/wireguard/wg1.conf": "[Interface]\nPrivateKey = " + auditPSK(5) + "\n\n[Peer]\nPublicKey = " + auditPSK(6) + "\nPresharedKey = " + auditPSK(7) + "\n",
		}, 1},
		{"audit-caddyfile.json", []string{string(catalog.ToolCaddyfile), "--" + string(FlagProfile), string(catalog.CNSA)}, 1000, map[string]string{
			"/etc/caddy/Caddyfile":     "{\n\tkey_type p384\n}\n\nsite.example.org {\n\ttls {\n\t\tcurves x25519mlkem768 secp384r1\n\t\tprotocols tls1.3\n\t}\n}\n\nimport conf.d/*\n",
			"/etc/caddy/conf.d/legacy": "legacy.example.org {\n\treverse_proxy localhost:8080\n}\n",
		}, 1},
		{"audit-gnupg-keyring.json", []string{string(catalog.ToolGnuPGKeyring)}, 1000, nil, 0},
		{"audit-x509-file.json", []string{string(catalog.ToolX509File), "/etc/letsencrypt/live/example.org/cert.pem"}, 1000, nil, 0},
		{"audit-jwks-file.json", []string{string(catalog.ToolJWKSFile), "/srv/jwks/keys.json"}, 1000, map[string]string{
			"/srv/jwks/keys.json": `{"keys":[{"kty":"EC","kid":"signing-2026","crv":"P-256","x":"AA","y":"AA"},{"kty":"AKP","kid":"pq-2026","alg":"ML-DSA-87","pub":"AA"}]}`,
		}, 0},
		{"audit-nginx-config.json", []string{string(catalog.ToolNginxConfig)}, 1000, map[string]string{
			"/etc/nginx/nginx.conf": "ssl_protocols TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:secp384r1;\n",
		}, 0},
		{"audit-apache-config.json", []string{string(catalog.ToolApacheConfig)}, 1000, map[string]string{
			"/etc/apache2/apache2.conf": "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n",
		}, 0},
		{"audit-haproxy-config.json", []string{string(catalog.ToolHAProxyConfig)}, 1000, map[string]string{
			"/etc/haproxy/haproxy.cfg": "frontend tls\n bind :443 ssl crt /etc/haproxy/cert.pem curves X25519MLKEM768:secp384r1 ssl-min-ver TLSv1.3\n",
		}, 0},
		{"audit-openssl-cnf.json", []string{string(catalog.ToolOpenSSLCNF)}, 1000, map[string]string{
			"/etc/ssl/openssl.cnf": "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = system_default\n[system_default]\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n",
		}, 0},
		{"audit-postfix-config.json", []string{string(catalog.ToolPostfixConfig)}, 1000, map[string]string{
			"/etc/postfix/main.cf":   "compatibility_level = 3.8\nconfig_directory = /etc/postfix\n",
			"/etc/postfix/master.cf": "smtp inet n - y - - smtpd\nsmtp unix - - y - - smtp\n",
		}, 0},
		{"audit-openvpn-config.json", []string{string(catalog.ToolOpenVPNConfig)}, 1000, map[string]string{
			"/etc/openvpn/server/server.conf": "dev tun\nserver 192.0.2.0 255.255.255.0\ndh none\ntls-crypt tc.key\ntls-version-min 1.2\n",
		}, 0},
		{"audit-ssh-client-config.json", []string{string(catalog.ToolSSHClientConfig)}, 1000, map[string]string{
			"/etc/ssh/ssh_config":                     "Include /etc/ssh/ssh_config.d/*.conf\nHost *\n    SendEnv LANG LC_*\n",
			"/etc/ssh/ssh_config.d/10-hardening.conf": "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\nHostKeyAlgorithms ssh-mldsa44-ed25519\n",
		}, 0},
		{"audit-dovecot-config.json", []string{string(catalog.ToolDovecotConfig)}, 1000, map[string]string{
			"/etc/dovecot/dovecot.conf":       "!include_try conf.d/*.conf\n",
			"/etc/dovecot/conf.d/10-ssl.conf": "ssl = yes\nssl_min_protocol = TLSv1.2\n",
		}, 0},
	} {
		t.Run(tc.golden, func(t *testing.T) {
			base := fixtureBase(t)
			files := tc.files
			if tc.golden == "audit-x509-file.json" {
				files = map[string]string{"/etc/letsencrypt/live/example.org/cert.pem": selfSignedP384(t)}
			}
			if tc.golden == "audit-haproxy-config.json" {
				files = map[string]string{
					"/etc/haproxy/haproxy.cfg": "frontend tls\n bind :443 ssl crt /etc/haproxy/cert.pem curves X25519MLKEM768:secp384r1 ssl-min-ver TLSv1.3\n",
					"/etc/haproxy/cert.pem":    selfSignedP384(t),
				}
			}
			writeFixture(t, base, files)
			ex := &fakeExec{out: []byte(auditGnuPGColons)}
			deps := testAuditDeps(base, tc.euid, ex)
			home := filepath.Join(base, "home", "alice", ".gnupg")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, "pubring.kbx"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			deps.openDir = func(p string, _ []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
				if p != "/home/alice/.gnupg" {
					return nil, nil, discover.ReasonNotFound, &discover.PathError{Path: p, Reason: discover.ReasonNotFound}
				}
				d, err := os.Open(home)
				return d, []discover.ChainStat{
					{Path: "/", Mode: testModeDirectory | 0o755}, {Path: "/home", Mode: testModeDirectory | 0o755},
					{Path: "/home/alice", Mode: testModeDirectory | 0o750, Uid: uint32(tc.euid)},
					{Path: "/home/alice/.gnupg", Mode: testModeDirectory | 0o700, Uid: uint32(tc.euid)},
				}, discover.ReasonNone, err
			}
			args := append(tc.args, "--"+string(FlagFormat), string(FormatJSON))
			code, r, output, stderr := runAuditCLI(t, args, deps)
			if code != tc.code || stderr != "" {
				t.Fatalf("exit %d stderr %q\n%s", code, stderr, output)
			}
			if r.Privilege == "" || len(r.Targets) == 0 {
				t.Fatalf("report %+v", r)
			}
			writeOrCompareIntegrationGolden(t, tc.golden, output)
		})
	}
}

func TestConfigAuditHandsReferencedCertificatesToX509(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local audits are Linux-only")
	}
	for _, tc := range []struct {
		tool, root, cert, config string
	}{
		{string(catalog.ToolNginxConfig), "/etc/nginx/nginx.conf", "/etc/nginx/ssl/site.crt", "server { ssl_certificate /etc/nginx/ssl/site.crt; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768; }"},
		{string(catalog.ToolHAProxyConfig), "/etc/haproxy/haproxy.cfg", "/etc/haproxy/certs/site.pem", "frontend tls\n bind :443 ssl crt /etc/haproxy/certs/site.pem curves X25519MLKEM768"},
	} {
		t.Run(tc.tool, func(t *testing.T) {
			base := fixtureBase(t)
			writeFixture(t, base, map[string]string{tc.root: tc.config, tc.cert: selfSignedP384(t)})
			code, report, _, errText := runAuditCLI(t, []string{tc.tool}, testAuditDeps(base, 1000, &fakeExec{}))
			if code != 0 || errText != "" {
				t.Fatalf("audit code=%d err=%q", code, errText)
			}
			for _, target := range report.Targets {
				if target.Tool == catalog.ToolX509File && target.Address == tc.cert {
					if len(target.Findings) == 0 {
						t.Fatalf("referenced certificate was not graded: %+v", target)
					}
					return
				}
			}
			t.Fatalf("x509-file target for referenced certificate missing: %+v", report.Targets)
		})
	}
}

func TestCertificateReferenceHandoffDeduplicatesAndCapsAt64(t *testing.T) {
	base := fixtureBase(t)
	cert := selfSignedP384(t)
	paths := make([]string, 0, 66)
	for i := 0; i < 65; i++ {
		p := "/etc/nginx/ssl/cert" + strconv.Itoa(i) + catalog.CertificateExtCRT()
		writeFixture(t, base, map[string]string{p: cert})
		paths = append(paths, p)
	}
	paths = append(paths, paths[0])
	opt := local.Options{Profile: catalog.Pragmatic, Privilege: testPrivilege{euid: 1000}, Files: fixtureFiles{base: base}, DocURL: checkDocURL}
	targets, unchecked := runCertificateReferences(context.Background(), paths, opt)
	if len(targets) != 64 || len(unchecked) != 1 || unchecked[0].Reason != report.UncheckedTruncated {
		t.Fatalf("certificate handoff targets=%d unchecked=%+v; want 64 and truncated", len(targets), unchecked)
	}
}

func TestCertificateReferenceHandoffSkipsExistingX509Target(t *testing.T) {
	paths := []string{"/etc/nginx/ssl/site.crt", "/etc/nginx/ssl/other.crt"}
	targets := []report.Target{{Tool: catalog.ToolX509File, Address: paths[0]}}
	got := excludeAuditedCertificatePaths(paths, targets)
	if len(got) != 1 || got[0] != paths[1] {
		t.Fatalf("existing X.509 target was not excluded: %v", got)
	}
}

func TestAuditSSHDTNeedsRootAndRunsExactArgv(t *testing.T) {
	base := fixtureBase(t)
	writeFixture(t, base, map[string]string{"/etc/ssh/sshd_config": "", "/etc/ssh/ssh_host_ed25519_key.pub": "ssh-ed25519 AAAA host\n"})
	ex := &fakeExec{out: []byte("kexalgorithms mlkem768x25519-sha256\nhostkeyalgorithms ssh-ed25519\nhostkey /etc/ssh/ssh_host_ed25519_key\n")}
	args := []string{string(catalog.ToolSSHDConfig), "--" + string(FlagSSHDT), "--" + string(FlagFormat), string(FormatJSON)}
	code, _, out, stderr := runAuditCLI(t, args, testAuditDeps(base, 1000, ex))
	if code != 2 || stderr != "--sshd-T needs root; run under sudo\n" || len(out) != 0 || len(ex.calls) != 0 {
		t.Fatalf("non-root: exit %d stderr %q calls %v", code, stderr, ex.calls)
	}
	code, r, _, stderr := runAuditCLI(t, args, testAuditDeps(base, 0, ex))
	if code != 0 || stderr != "" || len(ex.calls) != 1 || ex.calls[0] != "/usr/sbin/sshd -T" {
		t.Fatalf("root: exit %d stderr %q calls %v", code, stderr, ex.calls)
	}
	if r.Privilege != report.PrivilegeRoot || r.Targets[0].Findings[0].Reason != catalog.ReasonSSHDConfigEffectiveFromSSHDT {
		t.Fatalf("report %+v", r.Targets)
	}
}

func TestAuditUsageErrors(t *testing.T) {
	base := fixtureBase(t)
	dir := t.TempDir()
	writable := filepath.Join(dir, "writable")
	if err := os.MkdirAll(writable, 0o777); err != nil {
		t.Fatal(err)
	}
	_ = os.Chmod(writable, 0o777)
	fifo := filepath.Join(dir, "fifo")
	createFIFO(t, fifo, 0o600)
	ex := &fakeExec{}
	real := testAuditDeps(base, 0, ex)
	real.validateRoot = discover.ValidateOperatorRoot
	defer func() {
		if len(ex.calls) != 0 {
			t.Errorf("usage errors ran %v", ex.calls)
		}
	}()
	for _, tc := range []struct {
		args []string
		want string
	}{
		{nil, "usage: pqcmap audit TOOL [PATH]"},
		{[]string{string(catalog.ToolTLS)}, `unknown audit tool "` + string(catalog.ToolTLS) + `"`},
		{[]string{"nope"}, `unknown audit tool "nope"`},
		{[]string{string(catalog.ToolGnuPGKeyring), "/home/bob/.gnupg"}, "gnupg-keyring takes no PATH"},
		{[]string{string(catalog.ToolJWKSFile)}, "jwks-file needs PATH"},
		{[]string{string(catalog.ToolX509File), "/etc/ssl/../root/key"}, "contains .."},
		{[]string{string(catalog.ToolCaddyfile), "--" + string(FlagSSHDT)}, "--sshd-T applies to sshd-config only"},
		{[]string{string(catalog.ToolSSHDConfig), "/etc/ssh/sshd_config", "--" + string(FlagSSHDT)}, "--sshd-T reads the effective configuration of /usr/sbin/sshd and takes no PATH"},
		{[]string{string(catalog.ToolJWKSFile), filepath.Join(writable, "keys.json")}, "unsafe jwks-file directory " + writable + ": "},
		{[]string{string(catalog.ToolSSHDConfig), "--" + string(FlagAllowRoot), fifo}, "--allow-root " + fifo + ": not a directory"},
		{[]string{string(catalog.ToolSSHDConfig), "--" + string(FlagFormat), string(FormatMarkdown)}, "invalid audit options"},
		{[]string{string(catalog.ToolSSHDConfig), "a", "b"}, "usage: pqcmap audit"},
	} {
		code, _, out, stderr := runAuditCLI(t, tc.args, real)
		if code != 2 || !strings.Contains(stderr, tc.want) || len(out) != 0 {
			t.Errorf("%v: exit %d stderr %q", tc.args, code, stderr)
		}
	}
}

func TestAuditFlagsAfterPositionalsAndHelp(t *testing.T) {
	base := fixtureBase(t)
	writeFixture(t, base, map[string]string{"/srv/cfg/Caddyfile": "example.org {\n}\n"})
	deps := testAuditDeps(base, 1000, &fakeExec{})
	for _, args := range [][]string{
		{string(catalog.ToolCaddyfile), "/srv/cfg/Caddyfile", "--" + string(FlagFormat), string(FormatJSON), "--" + string(FlagAllowRoot), "/srv/cfg"},
		{"--" + string(FlagFormat), string(FormatJSON), string(catalog.ToolCaddyfile), "--" + string(FlagAllowRoot), "/srv/cfg", "/srv/cfg/Caddyfile"},
	} {
		code, r, _, stderr := runAuditCLI(t, args, deps)
		if code != 0 || stderr != "" || len(r.Targets) != 1 || r.Targets[0].Source != report.TargetSourceArgument {
			t.Fatalf("%v: exit %d stderr %q targets %+v unchecked %+v", args, code, stderr, r.Targets, r.Unchecked)
		}
	}
	var out, errOut bytes.Buffer
	if code := run([]string{string(CommandAudit), string(FlagHelpShort)}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "usage: pqcmap audit TOOL [PATH]") || !strings.Contains(out.String(), "-"+string(FlagSSHDT)) {
		t.Fatalf("help: %d %q %q", code, out.String(), errOut.String())
	}
	out.Reset()
	if code := run([]string{string(CommandHelp), string(CommandAudit)}, &out, &errOut); code != 0 || !strings.Contains(out.String(), "tools: apache-config, caddyfile, dovecot-config, gnupg-keyring, haproxy-config, jwks-file, nginx-config, openssl-cnf, openvpn-config, postfix-config, ssh-client-config, sshd-config, wireguard-config, x509-file") {
		t.Fatalf("help audit: %d %q", code, out.String())
	}
}

func TestAuditOutputsNeverCarryPSK(t *testing.T) {
	base := fixtureBase(t)
	psk, priv := auditPSK(0x33), auditPSK(0x44)
	writeFixture(t, base, map[string]string{"/etc/wireguard/wg0.conf": "[Interface]\nPrivateKey = " + priv + "\n[Peer]\nPresharedKey = " + psk + "\nPresharedKey = bad\n"})
	for _, format := range []OutputFormat{FormatJSON, FormatText} {
		var out, errOut bytes.Buffer
		runAudit(string(ProgramPQCMap), []string{string(catalog.ToolWireGuardConfig), "/etc/wireguard/wg0.conf", "--" + string(FlagFormat), string(format)}, &out, &errOut, testAuditDeps(base, 0, &fakeExec{}))
		all := out.String() + errOut.String()
		if strings.Contains(all, psk) || strings.Contains(all, priv) || out.Len() == 0 {
			t.Fatalf("%s output carries key material or is empty: %q", format, all)
		}
		// A valid PresharedKey followed by a malformed one invalidates the
		// peer: never all_peers_present.
		if !strings.Contains(all, string(catalog.ReasonWireGuardPSKMissingOnPeers)) || strings.Contains(all, string(catalog.ReasonWireGuardPSKAllPeersPresent)) || !strings.Contains(all, string(wireguard.ProblemMalformedPSK)) {
			t.Fatalf("%s outcome: %q", format, all)
		}
	}
	// Planted negative: the same assertion catches a PSK placed in output.
	if planted := "detail " + psk; !strings.Contains(planted, psk) {
		t.Fatal("planted PSK not detected")
	}
}

func TestAuditNonRootReportsRootOnlyGlobs(t *testing.T) {
	base := fixtureBase(t)
	writeFixture(t, base, map[string]string{"/etc/wireguard/wg0.conf": "[Interface]\n"})
	code, r, _, _ := runAuditCLI(t, []string{string(catalog.ToolWireGuardConfig), "--" + string(FlagFormat), string(FormatJSON)}, testAuditDeps(base, 1000, &fakeExec{}))
	if code != 0 || len(r.Targets) != 0 || len(r.Unchecked) != 1 || r.Unchecked[0].Reason != report.UncheckedRootRequired || !strings.HasSuffix(r.Unchecked[0].Detail, "rerun with sudo") || r.Privilege != report.PrivilegeDefault {
		t.Fatalf("exit %d report %+v", code, r)
	}
}

// TestCheckRunsAuditsOnEntriesOnly runs check with the real audit scanners:
// the drop-in and host key files are inventoried but audited through the main
// configuration, and an audit's unchecked entries reach the report. The
// escaping drop-in leaves the configuration partly read, so the target is
// graded only as far as it was read and check exits 3.
func TestCheckRunsAuditsOnEntriesOnly(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local discovery is Linux-only")
	}
	base := fixtureBase(t)
	writeFixture(t, base, map[string]string{
		"/etc/ssh/sshd_config":              "Include /etc/ssh/sshd_config.d/*.conf\n",
		"/etc/ssh/sshd_config.d/10-pq.conf": "KexAlgorithms mlkem768x25519-sha256\n",
		"/etc/ssh/ssh_host_ed25519_key.pub": "ssh-ed25519 AAAA host\n",
		"/root/escape.conf":                 "KexAlgorithms curve25519-sha256\n",
	})
	if err := os.Symlink(base+"/root/escape.conf", base+"/etc/ssh/sshd_config.d/20-escape.conf"); err != nil {
		t.Fatal(err)
	}
	registry := fakeScanners()
	for scheme, entry := range scanners {
		if strings.HasPrefix(string(scheme), string(catalog.SchemeAuditPrefix)) {
			registry[scheme] = entry
		}
	}
	deps := discoveryDeps{
		privilege:  testPrivilege{euid: 1000},
		files:      fixtureFiles{base: base},
		sockets:    func(string) ([]discover.RawSocket, []report.Unchecked, error) { return nil, nil, nil },
		localAddrs: func() ([]netip.Addr, error) { return nil, nil },
		dialer:     &routeDialer{},
		clock:      stillClock{},
		hostname:   func() (string, error) { return "testhost", nil },
		scanners:   registry,
		tools:      catalog.Default.Tools,
	}
	code, r, _, stderr := runDiscoveryCLI(t, runCheck, []string{"--" + string(FlagFormat), string(FormatJSON)}, deps)
	if stderr != "" {
		t.Fatalf("stderr %q", stderr)
	}
	var ids []string
	for _, target := range r.Targets {
		ids = append(ids, target.ID)
	}
	if len(ids) != 1 || ids[0] != discover.AuditTargetID(catalog.ToolSSHDConfig, "/etc/ssh/sshd_config") {
		t.Fatalf("targets %v", ids)
	}
	var kex []string
	for _, f := range r.Targets[0].Findings {
		if f.Check == catalog.CheckSSHKEX {
			kex = append(kex, string(f.Reason))
		}
	}
	// The escaping drop-in could not be read, so the effective lists are
	// unknown: no kex grade, and a parse error says why.
	if len(kex) != 0 || len(r.Targets[0].Errors) != 1 || !strings.Contains(r.Targets[0].Errors[0].Message, "configuration only partly read") {
		t.Fatalf("kex %v errors %+v", kex, r.Targets[0].Errors)
	}
	var files []string
	for _, f := range r.Inventory.Files {
		files = append(files, f.Path)
	}
	sort.Strings(files)
	if len(files) < 3 {
		t.Fatalf("inventory files %v", files)
	}
	escapes := 0
	for _, u := range r.Unchecked {
		if u.Reason == report.UncheckedSymlinkEscape && u.Subject == "/etc/ssh/sshd_config.d/20-escape.conf" {
			escapes++
		}
	}
	// Discovery and the audit both meet the escaping drop-in; it is listed once.
	if escapes != 1 {
		t.Fatalf("unchecked %+v", r.Unchecked)
	}
	if code != 3 {
		t.Fatalf("exit %d", code)
	}
}

// flakyFiles fails every open of one path after the first, as when a file
// becomes unreadable between discovery and the audit.
type flakyFiles struct {
	fixtureFiles
	path   string
	reason discover.Reason
	mu     *sync.Mutex
	opens  *int
}

func (f flakyFiles) Open(p string, roots []string) (*os.File, string, discover.Reason, error) {
	if p == f.path {
		f.mu.Lock()
		*f.opens++
		n := *f.opens
		f.mu.Unlock()
		if n > 1 {
			return nil, "", f.reason, &discover.PathError{Path: p, Component: p, Reason: f.reason, Detail: p + ": " + discover.RootRequiredHint}
		}
	}
	return f.fixtureFiles.Open(p, roots)
}

func uncheckedOnlyDeps(t *testing.T, euid int, files discover.FileAccess, scanner scanner) discoveryDeps {
	registry := fakeScanners()
	registry[catalog.AuditScheme(catalog.ToolSSHDConfig)] = scannerEntry{fn: scanner}
	return discoveryDeps{
		privilege:  testPrivilege{euid: euid},
		files:      files,
		sockets:    func(string) ([]discover.RawSocket, []report.Unchecked, error) { return nil, nil, nil },
		localAddrs: func() ([]netip.Addr, error) { return nil, nil },
		dialer:     &routeDialer{},
		clock:      stillClock{},
		hostname:   func() (string, error) { return "testhost", nil },
		scanners:   registry,
		tools:      catalog.Default.Tools,
	}
}

// TestCheckKeepsUncheckedOnlyAudits: an audit that can only list its file as
// unchecked adds no target, no error and no exit 3; only a real permission
// failure (a target with permission_denied) does.
func TestCheckKeepsUncheckedOnlyAudits(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("local discovery is Linux-only")
	}
	const entry = "/etc/ssh/sshd_config"
	base := fixtureBase(t)
	writeFixture(t, base, map[string]string{entry: "KexAlgorithms mlkem768x25519-sha256\n"})
	for _, reason := range []report.UncheckedReason{
		report.UncheckedRootRequired, report.UncheckedSymlinkEscape, report.UncheckedForeignKeyring,
		report.UncheckedNotRegularFile, report.UncheckedChangedDuringWalk, report.UncheckedPathOutsideRoots,
	} {
		t.Run(string(reason), func(t *testing.T) {
			runner := func(context.Context, local.Options) local.Result {
				return local.Result{Unchecked: []report.Unchecked{discover.NewUnchecked(report.UncheckedKindFile, entry, reason, "unchecked detail")}}
			}
			deps := uncheckedOnlyDeps(t, 1000, fixtureFiles{base: base}, auditScannerWith(catalog.ToolSSHDConfig, runner))
			code, r, _, stderr := runDiscoveryCLI(t, runCheck, []string{"--" + string(FlagFormat), string(FormatJSON)}, deps)
			if code != 0 || stderr != "" || len(r.Targets) != 0 {
				t.Fatalf("exit %d stderr %q targets %+v", code, stderr, r.Targets)
			}
			found := false
			for _, u := range r.Unchecked {
				found = found || (u.Reason == reason && u.Subject == entry)
			}
			if !found {
				t.Fatalf("unchecked %+v", r.Unchecked)
			}
		})
	}
	t.Run("real runner, file unreadable after discovery", func(t *testing.T) {
		opens := 0
		files := flakyFiles{fixtureFiles: fixtureFiles{base: base}, path: entry, reason: discover.ReasonRootRequired, mu: &sync.Mutex{}, opens: &opens}
		deps := uncheckedOnlyDeps(t, 1000, files, auditScanner(catalog.ToolSSHDConfig))
		code, r, _, _ := runDiscoveryCLI(t, runCheck, []string{"--" + string(FlagFormat), string(FormatJSON)}, deps)
		if code != 0 || len(r.Targets) != 0 {
			t.Fatalf("exit %d targets %+v", code, r.Targets)
		}
		found := false
		for _, u := range r.Unchecked {
			found = found || (u.Reason == report.UncheckedRootRequired && u.Subject == entry && strings.HasSuffix(u.Detail, discover.RootRequiredHint))
		}
		if !found {
			t.Fatalf("unchecked %+v", r.Unchecked)
		}
	})
	t.Run("real permission failure at euid 0", func(t *testing.T) {
		opens := 0
		files := flakyFiles{fixtureFiles: fixtureFiles{base: base}, path: entry, reason: discover.ReasonRootRequired, mu: &sync.Mutex{}, opens: &opens}
		deps := uncheckedOnlyDeps(t, 0, files, auditScanner(catalog.ToolSSHDConfig))
		code, r, _, _ := runDiscoveryCLI(t, runCheck, []string{"--" + string(FlagFormat), string(FormatJSON)}, deps)
		if code != 3 || len(r.Targets) != 1 || r.Targets[0].Verdict != catalog.Error || len(r.Targets[0].Errors) != 1 || r.Targets[0].Errors[0].Code != codes.CodePermissionDenied {
			t.Fatalf("exit %d targets %+v", code, r.Targets)
		}
	})
}

func TestAuditScannerWithoutCheckContext(t *testing.T) {
	scan := auditScanner(catalog.ToolCaddyfile)
	target := scan(context.Background(), targetArg{raw: "audit://caddyfile/nonexistent/Caddyfile", address: "/nonexistent/Caddyfile"}, scanOptions{profile: catalog.Pragmatic})
	if target.Verdict != "" || target.ID != "audit://caddyfile/nonexistent/Caddyfile" || len(target.Errors) != 0 {
		t.Fatalf("placeholder %+v", target)
	}
	run := &auditRun{}
	ctx := context.WithValue(context.Background(), auditRunKey{}, run)
	placeholder := scan(ctx, targetArg{raw: "audit://caddyfile/nonexistent/Caddyfile", address: "/nonexistent/Caddyfile"}, scanOptions{profile: catalog.Pragmatic})
	kept, unchecked := run.apply([]report.Target{placeholder}, nil)
	if len(kept) != 0 || len(unchecked) != 1 || unchecked[0].Reason != report.UncheckedPathOutsideRoots {
		t.Fatalf("kept %+v unchecked %+v", kept, unchecked)
	}
}
