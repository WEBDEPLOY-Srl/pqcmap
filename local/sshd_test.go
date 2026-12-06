// SPDX-License-Identifier: Apache-2.0
package local

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/sshdconfig"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

const (
	pubEd25519 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExample root@host\n"
	pubRSA     = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQExample root@host\n"
	pubECDSA   = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYExample root@host\n"
	pubMLDSA   = "ssh-mldsa44-ed25519 AAAAE3NzaC1tbGRzYTQ0LWVkMjU1MTkExample root@host\n"
)

func dpkgStatus(version string) string {
	return "Package: openssh-server\nStatus: install ok installed\nVersion: " + version + "\n\n"
}

func pacmanFiles(version string) map[string]string {
	return map[string]string{
		"/var/lib/pacman/local/ALPM_DB_VERSION":              "9\n",
		"/var/lib/pacman/local/openssh-" + version + "/desc": "%NAME%\nopenssh\n\n%VERSION%\n" + version + "\n",
	}
}

func sshdFixture(t *testing.T, config string, extra map[string]string) fixture {
	files := map[string]string{
		"/etc/ssh/sshd_config":              config,
		"/etc/ssh/ssh_host_ed25519_key.pub": pubEd25519,
		"/etc/ssh/ssh_host_rsa_key.pub":     pubRSA,
	}
	for k, v := range extra {
		files[k] = v
	}
	return newFixture(t, files)
}

func runSSHD(t *testing.T, f fixture, euid int) Result {
	t.Helper()
	return RunSSHDConfig(context.Background(), testOptions(f, euid))
}

var hostKeysEdRSA = []catalog.Reason{catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysEd25519Offered, catalog.ReasonSSHHostkeysRSAOffered}

func TestSSHDDefaultsPerVersion(t *testing.T) {
	for _, tc := range []struct {
		name     string
		packages map[string]string
		kex      []catalog.Reason
		version  string
	}{
		{"9.2", map[string]string{"/var/lib/dpkg/status": dpkgStatus("1:9.2p1-2+deb12u3")}, []catalog.Reason{
			catalog.ReasonSSHKEXSntrupOnlyPQOffered, catalog.ReasonSSHKEXWeakCurveKEXOffered, catalog.ReasonSSHKEXECDHP384Offered,
			catalog.ReasonSSHKEXECDHP521Offered, catalog.ReasonSSHKEXFFDH3072OrMoreOffered, catalog.ReasonSSHKEXDHGexOffered,
			catalog.ReasonSSHKEXWeakKEXOffered,
		}, "9.2"},
		{"10.0", map[string]string{"/var/lib/dpkg/status": dpkgStatus("1:10.0p1-1")}, []catalog.Reason{
			catalog.ReasonSSHKEXMlkemHybridOffered, catalog.ReasonSSHKEXWeakCurveKEXOffered, catalog.ReasonSSHKEXECDHP384Offered,
			catalog.ReasonSSHKEXECDHP521Offered,
		}, "10.0"},
		{"10.6", pacmanFiles("10.6p1-1"), []catalog.Reason{
			catalog.ReasonSSHKEXMlkemHybridOffered, catalog.ReasonSSHKEXWeakCurveKEXOffered, catalog.ReasonSSHKEXECDHP384Offered,
			catalog.ReasonSSHKEXECDHP521Offered,
		}, "10.6"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := sshdFixture(t, "# defaults only\nPort 22\n", tc.packages)
			res := runSSHD(t, f, 1000)
			if res.Target == nil {
				t.Fatalf("no target: %v", res.Unchecked)
			}
			if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(tc.kex...)) {
				t.Errorf("kex %v", got)
			}
			if got := reasonsOf(catalog.CheckSSHHostkeys, res.Target); !equal(got, want(hostKeysEdRSA...)) {
				t.Errorf("hostkeys %v", got)
			}
			if got := reasonsOf(catalog.CheckSSHDConfig, res.Target); !equal(got, want(catalog.ReasonSSHDConfigDefaultsAssumed)) {
				t.Errorf("sshd.config %v", got)
			}
			for _, finding := range res.Target.Findings {
				if finding.Reason == catalog.ReasonSSHDConfigDefaultsAssumed && finding.Observed[string(catalog.EvidenceDefaultsVersion)] != tc.version {
					t.Errorf("defaults version %v", finding.Observed)
				}
			}
		})
	}
}

func TestSSHDUnknownVersionUsesOldestDefaults(t *testing.T) {
	res := runSSHD(t, sshdFixture(t, "", nil), 1000)
	for _, f := range res.Target.Findings {
		if f.Reason == catalog.ReasonSSHDConfigDefaultsAssumed {
			if f.Observed[string(catalog.EvidenceDefaultsVersion)] != "9.0" || f.Observed[string(catalog.EvidenceVersionDetected)] != false {
				t.Fatalf("observed %v", f.Observed)
			}
			return
		}
	}
	t.Fatalf("no defaults_assumed: %v", reasons(res.Target))
}

func TestSSHDExplicitListAndModifiers(t *testing.T) {
	v106 := map[string]string{"/var/lib/dpkg/status": dpkgStatus("1:10.6p1-1")}
	v92 := map[string]string{"/var/lib/dpkg/status": dpkgStatus("1:9.2p1-1")}
	for _, tc := range []struct {
		name, config string
		packages     map[string]string
		kex          []catalog.Reason
		config2      []catalog.Reason
	}{
		{"explicit", "KexAlgorithms mlkem768x25519-sha256\n", v106,
			[]catalog.Reason{catalog.ReasonSSHKEXMlkemHybridOffered},
			[]catalog.Reason{catalog.ReasonSSHDConfigExplicitLists, catalog.ReasonSSHDConfigDefaultsAssumed}},
		{"plus", "KexAlgorithms +mlkem768x25519-sha256\n", v92,
			[]catalog.Reason{catalog.ReasonSSHKEXMlkemHybridOffered, catalog.ReasonSSHKEXWeakCurveKEXOffered, catalog.ReasonSSHKEXECDHP384Offered,
				catalog.ReasonSSHKEXECDHP521Offered, catalog.ReasonSSHKEXFFDH3072OrMoreOffered, catalog.ReasonSSHKEXDHGexOffered, catalog.ReasonSSHKEXWeakKEXOffered},
			[]catalog.Reason{catalog.ReasonSSHDConfigExplicitLists, catalog.ReasonSSHDConfigDefaultsAssumed}},
		{"minus with wildcards", "KexAlgorithms=-curve25519*,ecdh-sha2-*\n", v106,
			[]catalog.Reason{catalog.ReasonSSHKEXMlkemHybridOffered},
			[]catalog.Reason{catalog.ReasonSSHDConfigExplicitLists, catalog.ReasonSSHDConfigDefaultsAssumed}},
		{"caret", "kexalgorithms ^diffie-hellman-group14-sha1\n", v106,
			[]catalog.Reason{catalog.ReasonSSHKEXMlkemHybridOffered, catalog.ReasonSSHKEXWeakCurveKEXOffered, catalog.ReasonSSHKEXECDHP384Offered,
				catalog.ReasonSSHKEXECDHP521Offered, catalog.ReasonSSHKEXWeakKEXOffered},
			[]catalog.Reason{catalog.ReasonSSHDConfigExplicitLists, catalog.ReasonSSHDConfigDefaultsAssumed}},
		{"first value wins", "KexAlgorithms \"sntrup761x25519-sha512\"\nKexAlgorithms mlkem768x25519-sha256\n", v106,
			[]catalog.Reason{catalog.ReasonSSHKEXSntrupOnlyPQOffered},
			[]catalog.Reason{catalog.ReasonSSHDConfigExplicitLists, catalog.ReasonSSHDConfigDefaultsAssumed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := runSSHD(t, sshdFixture(t, tc.config, tc.packages), 1000)
			if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(tc.kex...)) {
				t.Errorf("kex %v", got)
			}
			if got := reasonsOf(catalog.CheckSSHDConfig, res.Target); !equal(got, want(tc.config2...)) {
				t.Errorf("sshd.config %v", got)
			}
		})
	}
}

func TestSSHDHostKeyAlgorithmsIntersectPresentKeys(t *testing.T) {
	f := sshdFixture(t, "HostKeyAlgorithms ssh-ed25519,ecdsa-sha2-nistp256\n", map[string]string{"/var/lib/dpkg/status": dpkgStatus("1:10.6p1-1")})
	res := runSSHD(t, f, 1000)
	if got := reasonsOf(catalog.CheckSSHHostkeys, res.Target); !equal(got, want(catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysEd25519Offered)) {
		t.Fatalf("hostkeys %v", got)
	}
}

func TestSSHDMLDSAHostKeyOn106(t *testing.T) {
	f := sshdFixture(t, "", map[string]string{
		"/var/lib/dpkg/status":                      dpkgStatus("1:10.6p1-1"),
		"/etc/ssh/ssh_host_mldsa44_ed25519_key.pub": pubMLDSA,
	})
	res := runSSHD(t, f, 1000)
	if got := reasonsOf(catalog.CheckSSHHostkeys, res.Target); !equal(got, want(catalog.ReasonSSHHostkeysMLDSAHybridOffered, catalog.ReasonSSHHostkeysEd25519Offered, catalog.ReasonSSHHostkeysRSAOffered)) {
		t.Fatalf("hostkeys %v", got)
	}
	// 10.5 defaults do not offer ssh-mldsa44-ed25519, even with the key present.
	f = sshdFixture(t, "", map[string]string{
		"/var/lib/dpkg/status":                      dpkgStatus("1:10.5p1-1"),
		"/etc/ssh/ssh_host_mldsa44_ed25519_key.pub": pubMLDSA,
	})
	res = runSSHD(t, f, 1000)
	if got := reasonsOf(catalog.CheckSSHHostkeys, res.Target); !equal(got, want(hostKeysEdRSA...)) {
		t.Fatalf("10.5 hostkeys %v", got)
	}
}

func TestSSHDHostKeyDirectivesSelectPubFiles(t *testing.T) {
	f := sshdFixture(t, "HostKey /etc/ssh/ssh_host_ecdsa_key\n", map[string]string{
		"/var/lib/dpkg/status":            dpkgStatus("1:10.6p1-1"),
		"/etc/ssh/ssh_host_ecdsa_key.pub": pubECDSA,
	})
	res := runSSHD(t, f, 1000)
	if got := reasonsOf(catalog.CheckSSHHostkeys, res.Target); !equal(got, want(catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysEcdsaP256Offered)) {
		t.Fatalf("hostkeys %v", got)
	}
}

func TestSSHDIncludeGlobFirstValueWins(t *testing.T) {
	for _, include := range []string{"Include /etc/ssh/sshd_config.d/*.conf", "Include sshd_config.d/*.conf"} {
		f := sshdFixture(t, include+"\nKexAlgorithms curve25519-sha256\n", map[string]string{
			"/var/lib/dpkg/status":              dpkgStatus("1:10.6p1-1"),
			"/etc/ssh/sshd_config.d/10-pq.conf": "KexAlgorithms mlkem768x25519-sha256\n",
			"/etc/ssh/sshd_config.d/20-x.conf":  "KexAlgorithms ecdh-sha2-nistp384\n",
		})
		res := runSSHD(t, f, 1000)
		if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXMlkemHybridOffered)) {
			t.Errorf("%s: kex %v", include, got)
		}
	}
}

func TestSSHDMatchBlockIsIgnoredAndReported(t *testing.T) {
	config := "KexAlgorithms mlkem768x25519-sha256\nMatch User backup\n\tKexAlgorithms curve25519-sha256\n"
	res := runSSHD(t, sshdFixture(t, config, map[string]string{"/var/lib/dpkg/status": dpkgStatus("1:10.6p1-1")}), 1000)
	if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXMlkemHybridOffered)) {
		t.Fatalf("kex %v", got)
	}
	var found bool
	for _, f := range res.Target.Findings {
		if f.Reason != catalog.ReasonSSHDConfigUnparsedDirective {
			continue
		}
		found = true
		if f.Observed[string(catalog.EvidenceDirective)] != "KexAlgorithms" || f.Observed[string(catalog.EvidenceConfigLine)] != 3 ||
			f.Observed[string(catalog.EvidenceConfigFile)] != "/etc/ssh/sshd_config" || f.Observed[string(catalog.EvidenceProblem)] != string(sshdconfig.ProblemInMatchBlock) {
			t.Fatalf("observed %v", f.Observed)
		}
	}
	if !found {
		t.Fatalf("no unparsed_directive: %v", reasons(res.Target))
	}
	// A Match in an included file ends with that file.
	f := sshdFixture(t, "Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms mlkem768x25519-sha256\n", map[string]string{
		"/var/lib/dpkg/status":                 dpkgStatus("1:10.6p1-1"),
		"/etc/ssh/sshd_config.d/50-match.conf": "Match Group sftp\n\tForceCommand internal-sftp\n",
	})
	res = runSSHD(t, f, 1000)
	if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXMlkemHybridOffered)) {
		t.Fatalf("kex after included Match %v", got)
	}
}

func TestSSHDUnparsedLinesNeverCarryContent(t *testing.T) {
	config := "KexAlgorithms \"secret-looking-value\nKexAlgorithms a,,b\n"
	res := runSSHD(t, sshdFixture(t, config, nil), 1000)
	var problems []string
	for _, f := range res.Target.Findings {
		if f.Reason == catalog.ReasonSSHDConfigUnparsedDirective {
			problems = append(problems, f.Observed[string(catalog.EvidenceProblem)].(string))
		}
		for _, v := range f.Observed {
			if s, ok := v.(string); ok && strings.Contains(s, "secret-looking") {
				t.Fatalf("line content leaked: %v", f.Observed)
			}
		}
	}
	if strings.Join(problems, ",") != string(sshdconfig.ProblemBadQuoting)+","+string(sshdconfig.ProblemBadValue) {
		t.Fatalf("problems %v", problems)
	}
}

func TestSSHDSymlinkedDropIns(t *testing.T) {
	f := sshdFixture(t, "Include /etc/ssh/sshd_config.d/*.conf\n", map[string]string{
		"/var/lib/dpkg/status":           dpkgStatus("1:10.6p1-1"),
		"/etc/ssh/conf-available/x.conf": "KexAlgorithms mlkem768x25519-sha256\n",
		"/etc/ssh/sshd_config.d/.keep":   "",
	})
	f.symlink(t, "../conf-available/x.conf", "/etc/ssh/sshd_config.d/10-x.conf")
	res := runSSHD(t, f, 1000)
	if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXMlkemHybridOffered)) {
		t.Fatalf("in-root link not followed: %v %v", got, res.Unchecked)
	}
	f = sshdFixture(t, "Include /etc/ssh/sshd_config.d/*.conf\n", map[string]string{"/root/x": "KexAlgorithms mlkem768x25519-sha256\n"})
	f.symlink(t, f.path("/root/x"), "/etc/ssh/sshd_config.d/10-x.conf")
	res = runSSHD(t, f, 1000)
	if got := uncheckedReasons(res.Unchecked); !equal(got, []string{string(report.UncheckedSymlinkEscape) + " /etc/ssh/sshd_config.d/10-x.conf"}) {
		t.Fatalf("unchecked %v", got)
	}
	if got := reasonsOf(catalog.CheckSSHKEX, res.Target); equal(got, want(catalog.ReasonSSHKEXMlkemHybridOffered)) {
		t.Fatal("escaping link was read")
	}
}

func TestSSHDUnreadableDropInDirectoryIsRootRequired(t *testing.T) {
	skipAsRoot(t)
	f := sshdFixture(t, "Include /etc/ssh/sshd_config.d/*.conf\n", map[string]string{"/etc/ssh/sshd_config.d/10.conf": "KexAlgorithms mlkem768x25519-sha256\n"})
	if err := os.Chmod(f.path("/etc/ssh/sshd_config.d"), 0); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(f.path("/etc/ssh/sshd_config.d"), 0o755)
	res := runSSHD(t, f, 1000)
	if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedRootRequired || res.Unchecked[0].Subject != "/etc/ssh/sshd_config.d" ||
		!strings.HasSuffix(res.Unchecked[0].Detail, "rerun with sudo") {
		t.Fatalf("unchecked %+v", res.Unchecked)
	}
}

func TestSSHDUnreadableMainConfigIsRootRequired(t *testing.T) {
	skipAsRoot(t)
	f := sshdFixture(t, "KexAlgorithms mlkem768x25519-sha256\n", nil)
	if err := os.Chmod(f.path("/etc/ssh/sshd_config"), 0); err != nil {
		t.Fatal(err)
	}
	res := runSSHD(t, f, 1000)
	if res.Target != nil || len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedRootRequired || !strings.HasSuffix(res.Unchecked[0].Detail, "rerun with sudo") {
		t.Fatalf("result %+v", res)
	}
}

func TestSSHDMissingConfigIsNotFound(t *testing.T) {
	f := newFixture(t, map[string]string{"/etc/ssh/.keep": ""})
	res := runSSHD(t, f, 1000)
	if res.Target == nil || res.Target.Verdict != catalog.Error || len(res.Target.Errors) != 1 || res.Target.Errors[0].Code != codes.CodeNotFound {
		t.Fatalf("result %+v", res.Target)
	}
}

const sshdTOutput = "port 22\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\nhostkeyalgorithms ssh-ed25519,rsa-sha2-512,ssh-mldsa44-ed25519\nhostkey /etc/ssh/ssh_host_ed25519_key\nhostkey /etc/ssh/ssh_host_rsa_key\n"

func TestSSHDTRunsExactArgvAtEUIDZero(t *testing.T) {
	f := sshdFixture(t, "KexAlgorithms ecdh-sha2-nistp384\n", nil)
	ex := &recordingExec{out: []byte(sshdTOutput)}
	opt := testOptions(f, 0)
	opt.Exec, opt.SSHDT = ex, true
	res := RunSSHDConfig(context.Background(), opt)
	if len(ex.calls) != 1 || ex.calls[0].argv() != "/usr/sbin/sshd -T" {
		t.Fatalf("calls %+v", ex.calls)
	}
	if got := reasons(res.Target); !equal(got, want(catalog.ReasonSSHDConfigEffectiveFromSSHDT, catalog.ReasonSSHKEXMlkemHybridOffered,
		catalog.ReasonSSHKEXWeakCurveKEXOffered, catalog.ReasonSSHHostkeysNoPQHostkeyOffered, catalog.ReasonSSHHostkeysEd25519Offered,
		catalog.ReasonSSHHostkeysRSAOffered)) {
		t.Fatalf("reasons %v", got)
	}
}

func TestSSHDTRefusedOutsideRoot(t *testing.T) {
	f := sshdFixture(t, "", nil)
	ex := &recordingExec{out: []byte(sshdTOutput)}
	opt := testOptions(f, 1000)
	opt.Exec, opt.SSHDT = ex, true
	res := RunSSHDConfig(context.Background(), opt)
	if len(ex.calls) != 0 || res.Target == nil || res.Target.Errors[0].Message != SSHDTNeedsRoot {
		t.Fatalf("calls %+v result %+v", ex.calls, res.Target)
	}
}

func TestSSHDTOutputBound(t *testing.T) {
	f := sshdFixture(t, "", nil)
	for _, tc := range []struct {
		size int
		ok   bool
	}{{MaxOutputBytes, true}, {MaxOutputBytes + 1, false}} {
		out := []byte(sshdTOutput + strings.Repeat("#", tc.size-len(sshdTOutput)))
		opt := testOptions(f, 0)
		opt.Exec, opt.SSHDT = &recordingExec{out: out}, true
		res := RunSSHDConfig(context.Background(), opt)
		failed := len(res.Target.Errors) > 0 && res.Target.Errors[0].Code == codes.CodeExecFailed
		if failed == tc.ok {
			t.Fatalf("size %d: errors %+v", tc.size, res.Target.Errors)
		}
		if !tc.ok && !strings.Contains(res.Target.Errors[0].Message, "output larger than 1 MiB") {
			t.Fatalf("message %q", res.Target.Errors[0].Message)
		}
	}
}

func TestReadOutputBound(t *testing.T) {
	if data, err := readOutput(strings.NewReader(strings.Repeat("a", MaxOutputBytes))); err != nil || len(data) != MaxOutputBytes {
		t.Fatalf("exact bound: %d %v", len(data), err)
	}
	if _, err := readOutput(strings.NewReader(strings.Repeat("a", MaxOutputBytes+1))); !errors.Is(err, ErrOutputTooLarge) {
		t.Fatalf("bound plus one: %v", err)
	}
}

func TestSSHDTExitFailure(t *testing.T) {
	f := sshdFixture(t, "", nil)
	opt := testOptions(f, 0)
	opt.Exec, opt.SSHDT = &recordingExec{err: &ExitError{Program: ProgramSSHD, Status: 255}}, true
	res := RunSSHDConfig(context.Background(), opt)
	if res.Target.Verdict != catalog.Error || res.Target.Errors[0].Code != codes.CodeExecFailed || res.Target.Errors[0].Message != "/usr/sbin/sshd exited with status 255" {
		t.Fatalf("target %+v", res.Target)
	}
}

// assertSSHDPartial checks that only the uninterpreted-directive findings
// remain, with an include_unreadable entry, and that a parse error says the
// configuration was only partly read.
func assertSSHDPartial(t *testing.T, res Result) {
	t.Helper()
	if res.Target == nil {
		t.Fatalf("no target: %+v", res.Unchecked)
	}
	unreadable := false
	for _, f := range res.Target.Findings {
		if f.Reason != catalog.ReasonSSHDConfigUnparsedDirective {
			t.Fatalf("graded a partly read configuration: %v", reasons(res.Target))
		}
		if f.Observed[string(catalog.EvidenceProblem)] == string(sshdconfig.ProblemIncludeUnreadable) && f.Observed[string(catalog.EvidenceDirective)] == "Include" {
			unreadable = true
		}
	}
	partial := false
	for _, e := range res.Target.Errors {
		partial = partial || (e.Code == codes.CodeParseError && strings.HasSuffix(e.Message, "configuration only partly read; ssh.kex and ssh.hostkeys not graded"))
	}
	if !unreadable || !partial || res.Target.Verdict != catalog.Error {
		t.Fatalf("findings %v errors %+v", reasons(res.Target), res.Target.Errors)
	}
}

func TestSSHDUnreadableIncludeWithholdsGrades(t *testing.T) {
	v106 := map[string]string{"/var/lib/dpkg/status": dpkgStatus("1:10.6p1-1")}
	t.Run("escaping link", func(t *testing.T) {
		f := sshdFixture(t, "Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms mlkem768x25519-sha256\n", map[string]string{"/root/x": "KexAlgorithms curve25519-sha256\n"})
		f.symlink(t, f.path("/root/x"), "/etc/ssh/sshd_config.d/10-x.conf")
		res := runSSHD(t, f, 1000)
		assertSSHDPartial(t, res)
		if got := uncheckedReasons(res.Unchecked); !equal(got, []string{string(report.UncheckedSymlinkEscape) + " /etc/ssh/sshd_config.d/10-x.conf"}) {
			t.Fatalf("unchecked %v", got)
		}
	})
	t.Run("outside the roots", func(t *testing.T) {
		f := sshdFixture(t, "Include /srv/ssh/extra.conf\n", map[string]string{"/srv/ssh/extra.conf": "KexAlgorithms curve25519-sha256\n"})
		res := runSSHD(t, f, 1000)
		assertSSHDPartial(t, res)
		if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedPathOutsideRoots {
			t.Fatalf("unchecked %+v", res.Unchecked)
		}
	})
	t.Run("too large", func(t *testing.T) {
		f := sshdFixture(t, "Include /etc/ssh/big.conf\n", map[string]string{"/etc/ssh/big.conf": strings.Repeat("#", 1<<20+1)})
		assertSSHDPartial(t, runSSHD(t, f, 1000))
	})
	t.Run("unreadable file", func(t *testing.T) {
		skipAsRoot(t)
		f := sshdFixture(t, "Include /etc/ssh/secret.conf\n", nil)
		f.write(t, "/etc/ssh/secret.conf", "KexAlgorithms curve25519-sha256\n", 0)
		res := runSSHD(t, f, 1000)
		assertSSHDPartial(t, res)
		if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedRootRequired {
			t.Fatalf("unchecked %+v", res.Unchecked)
		}
	})
	t.Run("unreadable drop-in directory", func(t *testing.T) {
		skipAsRoot(t)
		f := sshdFixture(t, "Include /etc/ssh/sshd_config.d/*.conf\n", map[string]string{"/etc/ssh/sshd_config.d/10.conf": "KexAlgorithms curve25519-sha256\n"})
		if err := os.Chmod(f.path("/etc/ssh/sshd_config.d"), 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(f.path("/etc/ssh/sshd_config.d"), 0o755)
		assertSSHDPartial(t, runSSHD(t, f, 1000))
	})
	t.Run("missing literal include is skipped as sshd does", func(t *testing.T) {
		f := sshdFixture(t, "Include /etc/ssh/absent.conf\nKexAlgorithms mlkem768x25519-sha256\n", v106)
		res := runSSHD(t, f, 1000)
		if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXMlkemHybridOffered)) || len(res.Target.Errors) != 0 {
			t.Fatalf("kex %v errors %+v", got, res.Target.Errors)
		}
	})
	t.Run("glob without matches is complete", func(t *testing.T) {
		f := sshdFixture(t, "Include /etc/ssh/sshd_config.d/*.conf\nKexAlgorithms mlkem768x25519-sha256\n", v106)
		res := runSSHD(t, f, 1000)
		if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXMlkemHybridOffered)) || len(res.Target.Errors) != 0 {
			t.Fatalf("kex %v errors %+v", got, res.Target.Errors)
		}
	})
}

func TestSSHDTRequiresTrustedProgram(t *testing.T) {
	f := sshdFixture(t, "", nil)
	ex := &recordingExec{out: []byte(sshdTOutput), untrusted: map[Program]error{ProgramSSHD: errors.New("/usr/sbin is not owned by root")}}
	opt := testOptions(f, 0)
	opt.Exec, opt.SSHDT = ex, true
	res := RunSSHDConfig(context.Background(), opt)
	if len(ex.calls) != 0 || res.Target == nil || res.Target.Verdict != catalog.Error || len(res.Target.Errors) != 1 || res.Target.Errors[0].Code != codes.CodeUnsupported ||
		res.Target.Errors[0].Message != "/usr/sbin/sshd skipped: /usr/sbin is not owned by root; not run" {
		t.Fatalf("calls %+v target %+v", ex.calls, res.Target)
	}
}

// TestSSHDSystemdDropInIsApproved mirrors systemd 256 and later: the
// distribution links /etc/ssh/sshd_config.d/20-systemd-userdb.conf to the
// copy in /usr/lib/systemd/sshd_config.d, which grades without --allow-root.
func TestSSHDSystemdDropInIsApproved(t *testing.T) {
	const dropIn = "/etc/ssh/sshd_config.d/20-systemd-userdb.conf"
	f := sshdFixture(t, "Include /etc/ssh/sshd_config.d/*.conf\n", map[string]string{
		"/var/lib/dpkg/status": dpkgStatus("1:10.6p1-1"),
		"/usr/lib/systemd/sshd_config.d/20-systemd-userdb.conf": "AuthorizedKeysCommand /usr/bin/userdbctl ssh-authorized-keys %u\nKexAlgorithms mlkem768x25519-sha256\n",
	})
	f.symlink(t, "../../../usr/lib/systemd/sshd_config.d/20-systemd-userdb.conf", dropIn)
	res := runSSHD(t, f, 1000)
	if len(res.Unchecked) != 0 || res.Target == nil || len(res.Target.Errors) != 0 {
		t.Fatalf("unchecked %+v target %+v", res.Unchecked, res.Target)
	}
	if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXMlkemHybridOffered)) {
		t.Fatalf("drop-in not read: kex %v", got)
	}
	// A drop-in linked into a directory that is not approved, or a system
	// drop-in that links out of its root, is still a partial read.
	for name, target := range map[string]string{
		"non-approved directory": "/usr/lib/other/sshd_config.d/x.conf",
		"client drop-in dir":     "/usr/lib/systemd/ssh_config.d/x.conf",
		"link out of the root":   "/usr/lib/systemd/sshd_config.d/30-out.conf",
	} {
		t.Run(name, func(t *testing.T) {
			f := sshdFixture(t, "Include /etc/ssh/sshd_config.d/*.conf\n", map[string]string{
				"/usr/lib/other/sshd_config.d/x.conf":  "KexAlgorithms curve25519-sha256\n",
				"/usr/lib/systemd/ssh_config.d/x.conf": "KexAlgorithms curve25519-sha256\n",
			})
			if target == "/usr/lib/systemd/sshd_config.d/30-out.conf" {
				f.symlink(t, f.path("/usr/lib/other/sshd_config.d/x.conf"), target)
			}
			f.symlink(t, f.path(target), dropIn)
			res := runSSHD(t, f, 1000)
			assertSSHDPartial(t, res)
			if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedSymlinkEscape || res.Unchecked[0].Subject != dropIn {
				t.Fatalf("unchecked %+v", res.Unchecked)
			}
		})
	}
}

// TestSSHDFedoraCryptoPoliciesLayout mirrors stock Fedora and RHEL: the
// main file includes the drop-ins, 50-redhat.conf includes the
// crypto-policies back-end, and the back-end links to the active policy
// under /usr/share/crypto-policies. It grades without --allow-root.
func TestSSHDFedoraCryptoPoliciesLayout(t *testing.T) {
	const backEnd = "/etc/crypto-policies/back-ends/opensshserver.config"
	f := sshdFixture(t, "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin prohibit-password\n", map[string]string{
		"/var/lib/dpkg/status":                                 dpkgStatus("1:10.0p1-1"),
		"/etc/ssh/sshd_config.d/50-redhat.conf":                "Include " + backEnd + "\nSyslogFacility AUTHPRIV\n",
		"/usr/share/crypto-policies/DEFAULT/opensshserver.txt": "Ciphers aes256-gcm@openssh.com\nKexAlgorithms mlkem768x25519-sha256,ecdh-sha2-nistp384\nHostKeyAlgorithms ssh-ed25519,rsa-sha2-512\nRequiredRSASize 2048\n",
	})
	f.symlink(t, f.path("/usr/share/crypto-policies/DEFAULT/opensshserver.txt"), backEnd)
	res := runSSHD(t, f, 1000)
	if len(res.Unchecked) != 0 || res.Target == nil || len(res.Target.Errors) != 0 {
		t.Fatalf("unchecked %+v target %+v", res.Unchecked, res.Target)
	}
	if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXMlkemHybridOffered, catalog.ReasonSSHKEXECDHP384Offered)) {
		t.Fatalf("back-end not read: kex %v", got)
	}
	if got := reasonsOf(catalog.CheckSSHDConfig, res.Target); !equal(got, want(catalog.ReasonSSHDConfigExplicitLists)) {
		t.Fatalf("sshd.config %v", got)
	}
	// A back-end that links out of the approved roots is still a partial
	// read.
	f = sshdFixture(t, "Include /etc/ssh/sshd_config.d/*.conf\n", map[string]string{
		"/etc/ssh/sshd_config.d/50-redhat.conf": "Include " + backEnd + "\n",
		"/opt/policies/opensshserver.txt":       "KexAlgorithms curve25519-sha256\n",
	})
	f.symlink(t, f.path("/opt/policies/opensshserver.txt"), backEnd)
	res = runSSHD(t, f, 1000)
	assertSSHDPartial(t, res)
	if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedSymlinkEscape || res.Unchecked[0].Subject != backEnd {
		t.Fatalf("unchecked %+v", res.Unchecked)
	}
}
