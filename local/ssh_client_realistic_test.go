// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

const sshClientMain = "/etc/ssh/ssh_config"

func dpkgClientStatus(version string) string {
	return "Package: openssh-client\nStatus: install ok installed\nVersion: " + version + "\n\n"
}

// debianStockSSHConfig mirrors the system ssh_config of Debian 13: every
// setting is commented out except the ones under "Host *".
const debianStockSSHConfig = "# This is the ssh client system-wide configuration file.  See\n" +
	"# ssh_config(5) for more information.\n" +
	"# Any configuration value is only changed the first time it is set.\n" +
	"\n" +
	"Include /etc/ssh/ssh_config.d/*.conf\n" +
	"\n" +
	"Host *\n" +
	"#   ForwardAgent no\n" +
	"#   StrictHostKeyChecking ask\n" +
	"#   KexAlgorithms curve25519-sha256\n" +
	"    SendEnv LANG LC_*\n" +
	"    HashKnownHosts yes\n" +
	"    GSSAPIAuthentication yes\n"

// rhelStockSSHConfig mirrors the system ssh_config of RHEL 9.
const rhelStockSSHConfig = "# This is the ssh client system-wide configuration file.  See\n" +
	"# ssh_config(5) for more information.\n" +
	"\n" +
	"# Host *\n" +
	"#   ForwardAgent no\n" +
	"#   KexAlgorithms curve25519-sha256\n" +
	"\n" +
	"Include /etc/ssh/ssh_config.d/*.conf\n"

// rhelRedHatDropIn mirrors 50-redhat.conf: the crypto-policies back-end is
// included in a "Match final all" block, so it applies to every connection
// after the global values.
const rhelRedHatDropIn = "# The options here are in the \"Match final block\" to be applied as the last\n" +
	"# options and could be override by either per-user configuration or\n" +
	"# command-line options.\n" +
	"\n" +
	"Match final all\n" +
	"\tInclude /etc/crypto-policies/back-ends/openssh.config\n" +
	"\tGSSAPIAuthentication yes\n" +
	"\tForwardX11Trusted yes\n" +
	"\tSendEnv LANG LC_CTYPE LC_NUMERIC LC_TIME LC_COLLATE LC_MONETARY LC_MESSAGES\n"

// rhelCryptoPolicy is the classical DEFAULT policy back-end of RHEL 9.
const rhelCryptoPolicy = "Ciphers aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr,aes128-gcm@openssh.com,aes128-ctr\n" +
	"MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512\n" +
	"GSSAPIKexAlgorithms gss-curve25519-sha256-,gss-nistp256-sha256-,gss-group14-sha256-,gss-group16-sha512-\n" +
	"KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha256,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha1,diffie-hellman-group14-sha1\n" +
	"HostKeyAlgorithms ecdsa-sha2-nistp256,ecdsa-sha2-nistp256-cert-v01@openssh.com,ecdsa-sha2-nistp384,ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521,ecdsa-sha2-nistp521-cert-v01@openssh.com,ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,rsa-sha2-256,rsa-sha2-256-cert-v01@openssh.com,rsa-sha2-512,rsa-sha2-512-cert-v01@openssh.com\n" +
	"PubkeyAcceptedAlgorithms ecdsa-sha2-nistp256,ssh-ed25519,rsa-sha2-256,rsa-sha2-512\n"

const policyBackEnd = "/etc/crypto-policies/back-ends/openssh.config"

// outcomes is the pragmatic and the CNSA outcome of one reason.
type outcomes [2]catalog.Outcome

type sshClientCase struct {
	name    string
	files   map[string]string
	link    bool
	verdict outcomes
	// rows lists every finding of the checks it names, with its outcomes.
	rows map[catalog.Reason]outcomes
}

var (
	debianV10 = map[string]string{"/var/lib/dpkg/status": dpkgClientStatus("1:10.0p1-7")}
	debianV92 = map[string]string{"/var/lib/dpkg/status": dpkgClientStatus("1:9.2p1-2+deb12u3")}
)

func mergeFiles(parts ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, part := range parts {
		for k, v := range part {
			out[k] = v
		}
	}
	return out
}

func sshClientTarget(t *testing.T, tc sshClientCase, profile catalog.Profile) Result {
	t.Helper()
	res, _ := sshClientRun(t, tc, profile)
	return res
}

func sshClientRun(t *testing.T, tc sshClientCase, profile catalog.Profile) (Result, fixture) {
	t.Helper()
	f := newFixture(t, tc.files)
	if tc.link {
		f.symlink(t, f.path("/usr/share/crypto-policies/DEFAULT/openssh.txt"), policyBackEnd)
	}
	opt := testOptions(f, 1000)
	opt.Path = sshClientMain
	opt.Profile = profile
	res := Runners[catalog.ToolSSHClientConfig](context.Background(), opt)
	if res.Target == nil {
		t.Fatalf("%s: no target; unchecked %+v", profile, res.Unchecked)
	}
	return res, f
}

// TestSSHClientRealisticConfigs grades hand-written copies of distribution
// and hardened client configurations and asserts every row and the verdict
// under both profiles.
func TestSSHClientRealisticConfigs(t *testing.T) {
	cases := []sshClientCase{
		{
			name:    "debian 13 stock openssh 10.0 (client defaults add finite-field DH)",
			files:   mergeFiles(debianV10, map[string]string{sshClientMain: debianStockSSHConfig}),
			verdict: outcomes{catalog.Fail, catalog.Fail},
			rows: map[catalog.Reason]outcomes{
				catalog.ReasonSSHKEXMlkemHybridOffered:       {catalog.Pass, catalog.Warn},
				catalog.ReasonSSHKEXWeakCurveKEXOffered:      {catalog.Info, catalog.Fail},
				catalog.ReasonSSHKEXECDHP384Offered:          {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXECDHP521Offered:          {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXFFDH3072OrMoreOffered:    {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXDHGexOffered:             {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHKEXWeakKEXOffered:           {catalog.Fail, catalog.Fail},
				catalog.ReasonSSHHostkeysNoPQHostkeyOffered:  {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHHostkeysEcdsaP256Offered:    {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHHostkeysEcdsaP384Offered:    {catalog.Info, catalog.Warn},
				catalog.ReasonSSHHostkeysEcdsaP521Offered:    {catalog.Info, catalog.Warn},
				catalog.ReasonSSHHostkeysEd25519Offered:      {catalog.Info, catalog.Fail},
				catalog.ReasonSSHHostkeysRSAOffered:          {catalog.Info, catalog.Info},
				catalog.ReasonSSHClientConfigDefaultsAssumed: {catalog.Info, catalog.Info},
			},
		},
		{
			name: "debian 13 with the systemd proxy drop-in: Host block ignored and counted",
			files: mergeFiles(debianV10, map[string]string{
				sshClientMain: debianStockSSHConfig,
				"/etc/ssh/ssh_config.d/20-systemd-ssh-proxy.conf": "Host unix/* vsock/*\n    ProxyCommand /usr/lib/systemd/systemd-ssh-proxy %h %p\n    ProxyUseFdpass yes\n    CheckHostIP no\n",
			}),
			verdict: outcomes{catalog.Fail, catalog.Fail},
			rows: map[catalog.Reason]outcomes{
				catalog.ReasonSSHKEXMlkemHybridOffered:           {catalog.Pass, catalog.Warn},
				catalog.ReasonSSHKEXWeakCurveKEXOffered:          {catalog.Info, catalog.Fail},
				catalog.ReasonSSHKEXECDHP384Offered:              {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXECDHP521Offered:              {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXFFDH3072OrMoreOffered:        {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXDHGexOffered:                 {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHKEXWeakKEXOffered:               {catalog.Fail, catalog.Fail},
				catalog.ReasonSSHHostkeysNoPQHostkeyOffered:      {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHHostkeysEcdsaP256Offered:        {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHHostkeysEcdsaP384Offered:        {catalog.Info, catalog.Warn},
				catalog.ReasonSSHHostkeysEcdsaP521Offered:        {catalog.Info, catalog.Warn},
				catalog.ReasonSSHHostkeysEd25519Offered:          {catalog.Info, catalog.Fail},
				catalog.ReasonSSHHostkeysRSAOffered:              {catalog.Info, catalog.Info},
				catalog.ReasonSSHClientConfigDefaultsAssumed:     {catalog.Info, catalog.Info},
				catalog.ReasonSSHClientConfigScopedBlocksIgnored: {catalog.Info, catalog.Info},
			},
		},
		{
			name: "rhel 9 stock: crypto-policies back-end included from Match final all",
			files: map[string]string{
				sshClientMain:                                    rhelStockSSHConfig,
				"/etc/ssh/ssh_config.d/50-redhat.conf":           rhelRedHatDropIn,
				"/usr/share/crypto-policies/DEFAULT/openssh.txt": rhelCryptoPolicy,
			},
			link:    true,
			verdict: outcomes{catalog.Fail, catalog.Fail},
			rows: map[catalog.Reason]outcomes{
				catalog.ReasonSSHKEXNoPQKEXOffered:          {catalog.Fail, catalog.Fail},
				catalog.ReasonSSHKEXWeakCurveKEXOffered:     {catalog.Info, catalog.Fail},
				catalog.ReasonSSHKEXECDHP384Offered:         {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXECDHP521Offered:         {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXFFDH3072OrMoreOffered:   {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXDHGexOffered:            {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHKEXWeakKEXOffered:          {catalog.Fail, catalog.Fail},
				catalog.ReasonSSHHostkeysNoPQHostkeyOffered: {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHHostkeysEcdsaP256Offered:   {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHHostkeysEcdsaP384Offered:   {catalog.Info, catalog.Warn},
				catalog.ReasonSSHHostkeysEcdsaP521Offered:   {catalog.Info, catalog.Warn},
				catalog.ReasonSSHHostkeysEd25519Offered:     {catalog.Info, catalog.Fail},
				catalog.ReasonSSHHostkeysRSAOffered:         {catalog.Info, catalog.Info},
				catalog.ReasonSSHClientConfigExplicitLists:  {catalog.Info, catalog.Info},
			},
		},
		{
			name: "debian 13 hardened key exchange, default host key algorithms",
			files: mergeFiles(debianV10, map[string]string{
				sshClientMain: debianStockSSHConfig,
				"/etc/ssh/ssh_config.d/10-hardening.conf": "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n",
			}),
			verdict: outcomes{catalog.Warn, catalog.Fail},
			rows: map[catalog.Reason]outcomes{
				catalog.ReasonSSHKEXMlkemHybridOffered:       {catalog.Pass, catalog.Warn},
				catalog.ReasonSSHHostkeysNoPQHostkeyOffered:  {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHHostkeysEcdsaP256Offered:    {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHHostkeysEcdsaP384Offered:    {catalog.Info, catalog.Warn},
				catalog.ReasonSSHHostkeysEcdsaP521Offered:    {catalog.Info, catalog.Warn},
				catalog.ReasonSSHHostkeysEd25519Offered:      {catalog.Info, catalog.Fail},
				catalog.ReasonSSHHostkeysRSAOffered:          {catalog.Info, catalog.Info},
				catalog.ReasonSSHClientConfigExplicitLists:   {catalog.Info, catalog.Info},
				catalog.ReasonSSHClientConfigDefaultsAssumed: {catalog.Info, catalog.Info},
			},
		},
		{
			name: "debian 13 fully hardened global lists",
			files: mergeFiles(debianV10, map[string]string{
				sshClientMain: debianStockSSHConfig,
				"/etc/ssh/ssh_config.d/10-hardening.conf": "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\nHostKeyAlgorithms ssh-mldsa44-ed25519\n",
			}),
			verdict: outcomes{catalog.Pass, catalog.Warn},
			rows: map[catalog.Reason]outcomes{
				catalog.ReasonSSHKEXMlkemHybridOffered:      {catalog.Pass, catalog.Warn},
				catalog.ReasonSSHHostkeysMLDSAHybridOffered: {catalog.Pass, catalog.Warn},
				catalog.ReasonSSHClientConfigExplicitLists:  {catalog.Info, catalog.Info},
			},
		},
		{
			name: "host block override only: ignored and counted, defaults graded",
			files: mergeFiles(debianV10, map[string]string{
				sshClientMain: "Host legacy.example.org\n    KexAlgorithms +diffie-hellman-group1-sha1\n    HostKeyAlgorithms +ssh-dss\n" +
					"Match host db.example.org\n    KexAlgorithms curve25519-sha256\n\n" + debianStockSSHConfig,
			}),
			verdict: outcomes{catalog.Fail, catalog.Fail},
			rows: map[catalog.Reason]outcomes{
				catalog.ReasonSSHKEXMlkemHybridOffered:           {catalog.Pass, catalog.Warn},
				catalog.ReasonSSHKEXWeakCurveKEXOffered:          {catalog.Info, catalog.Fail},
				catalog.ReasonSSHKEXECDHP384Offered:              {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXECDHP521Offered:              {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXFFDH3072OrMoreOffered:        {catalog.Info, catalog.Warn},
				catalog.ReasonSSHKEXDHGexOffered:                 {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHKEXWeakKEXOffered:               {catalog.Fail, catalog.Fail},
				catalog.ReasonSSHHostkeysNoPQHostkeyOffered:      {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHHostkeysEcdsaP256Offered:        {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHHostkeysEcdsaP384Offered:        {catalog.Info, catalog.Warn},
				catalog.ReasonSSHHostkeysEcdsaP521Offered:        {catalog.Info, catalog.Warn},
				catalog.ReasonSSHHostkeysEd25519Offered:          {catalog.Info, catalog.Fail},
				catalog.ReasonSSHHostkeysRSAOffered:              {catalog.Info, catalog.Info},
				catalog.ReasonSSHClientConfigDefaultsAssumed:     {catalog.Info, catalog.Info},
				catalog.ReasonSSHClientConfigScopedBlocksIgnored: {catalog.Info, catalog.Info},
			},
		},
		{
			name: "settings under Host * apply to every connection",
			files: mergeFiles(debianV10, map[string]string{
				sshClientMain: "Host *\n    KexAlgorithms mlkem768x25519-sha256\n    HostKeyAlgorithms ssh-mldsa44-ed25519\n",
			}),
			verdict: outcomes{catalog.Pass, catalog.Warn},
			rows: map[catalog.Reason]outcomes{
				catalog.ReasonSSHKEXMlkemHybridOffered:      {catalog.Pass, catalog.Warn},
				catalog.ReasonSSHHostkeysMLDSAHybridOffered: {catalog.Pass, catalog.Warn},
				catalog.ReasonSSHClientConfigExplicitLists:  {catalog.Info, catalog.Info},
			},
		},
		{
			name: "global value wins over an earlier Match final all value",
			files: mergeFiles(debianV10, map[string]string{
				sshClientMain: "Match final all\n    KexAlgorithms curve25519-sha256\n    HostKeyAlgorithms ssh-ed25519\nHost *\n    KexAlgorithms mlkem768x25519-sha256\n    HostKeyAlgorithms ssh-mldsa44-ed25519\n",
			}),
			verdict: outcomes{catalog.Pass, catalog.Warn},
			rows: map[catalog.Reason]outcomes{
				catalog.ReasonSSHKEXMlkemHybridOffered:      {catalog.Pass, catalog.Warn},
				catalog.ReasonSSHHostkeysMLDSAHybridOffered: {catalog.Pass, catalog.Warn},
				catalog.ReasonSSHClientConfigExplicitLists:  {catalog.Info, catalog.Info},
			},
		},
		{
			name: "first value wins over a later one",
			files: mergeFiles(debianV10, map[string]string{
				sshClientMain: "KexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\nKexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-mldsa44-ed25519\n",
			}),
			verdict: outcomes{catalog.Fail, catalog.Fail},
			rows: map[catalog.Reason]outcomes{
				catalog.ReasonSSHKEXNoPQKEXOffered:          {catalog.Fail, catalog.Fail},
				catalog.ReasonSSHKEXWeakCurveKEXOffered:     {catalog.Info, catalog.Fail},
				catalog.ReasonSSHHostkeysNoPQHostkeyOffered: {catalog.Warn, catalog.Fail},
				catalog.ReasonSSHHostkeysEd25519Offered:     {catalog.Info, catalog.Fail},
				catalog.ReasonSSHClientConfigExplicitLists:  {catalog.Info, catalog.Info},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for i, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
				res := sshClientTarget(t, tc, profile)
				if res.Target.Verdict != tc.verdict[i] || len(res.Target.Errors) != 0 || len(res.Unchecked) != 0 {
					t.Fatalf("%s verdict %s errors %+v unchecked %+v; want %s", profile, res.Target.Verdict, res.Target.Errors, res.Unchecked, tc.verdict[i])
				}
				got := map[catalog.Reason]catalog.Outcome{}
				for _, finding := range res.Target.Findings {
					got[finding.Reason] = finding.Outcome
				}
				if len(got) != len(tc.rows) {
					t.Errorf("%s rows %v; want %v", profile, got, tc.rows)
				}
				for reason, want := range tc.rows {
					if got[reason] != want[i] {
						t.Errorf("%s %s = %q; want %q", profile, reason, got[reason], want[i])
					}
				}
			}
		})
	}
}

// TestSSHClientModifiers applies "+", "-" and "^" to the client defaults of
// 9.2 (sntrup only, finite-field DH), 10.0 and 10.6 (ML-KEM hybrid, and the
// finite-field methods only the client keeps).
func TestSSHClientModifiers(t *testing.T) {
	ffdh := []catalog.Reason{catalog.ReasonSSHKEXFFDH3072OrMoreOffered, catalog.ReasonSSHKEXDHGexOffered, catalog.ReasonSSHKEXWeakKEXOffered}
	curves := []catalog.Reason{catalog.ReasonSSHKEXWeakCurveKEXOffered, catalog.ReasonSSHKEXECDHP384Offered, catalog.ReasonSSHKEXECDHP521Offered}
	join := func(parts ...[]catalog.Reason) []catalog.Reason {
		var out []catalog.Reason
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	one := func(r catalog.Reason) []catalog.Reason { return []catalog.Reason{r} }
	v106 := map[string]string{"/var/lib/dpkg/status": dpkgClientStatus("1:10.6p1-1")}
	for _, tc := range []struct {
		name, value string
		version     map[string]string
		want        []catalog.Reason
	}{
		{"9.2 no directive", "", debianV92, join(one(catalog.ReasonSSHKEXSntrupOnlyPQOffered), curves, ffdh)},
		{"9.2 plus appends", "+mlkem768x25519-sha256", debianV92, join(one(catalog.ReasonSSHKEXMlkemHybridOffered), curves, ffdh)},
		{"9.2 caret prepends", "^mlkem768x25519-sha256", debianV92, join(one(catalog.ReasonSSHKEXMlkemHybridOffered), curves, ffdh)},
		{"9.2 minus removes with wildcards", "-sntrup761x25519-sha512@openssh.com,diffie-hellman-*", debianV92, join(one(catalog.ReasonSSHKEXNoPQKEXOffered), curves)},
		{"10.0 no directive", "", debianV10, join(one(catalog.ReasonSSHKEXMlkemHybridOffered), curves, ffdh)},
		{"10.0 minus removes the hybrid", "-mlkem768x25519-sha256", debianV10, join(one(catalog.ReasonSSHKEXSntrupOnlyPQOffered), curves, ffdh)},
		{"10.0 minus removes the finite-field methods", "-diffie-hellman-*", debianV10, join(one(catalog.ReasonSSHKEXMlkemHybridOffered), curves)},
		{"10.0 plus a weak method", "+diffie-hellman-group14-sha1", debianV10, join(one(catalog.ReasonSSHKEXMlkemHybridOffered), curves, ffdh)},
		{"10.0 caret keeps the rest", "^curve25519-sha256", debianV10, join(one(catalog.ReasonSSHKEXMlkemHybridOffered), curves, ffdh)},
		{"10.6 no directive", "", v106, join(one(catalog.ReasonSSHKEXMlkemHybridOffered), curves, ffdh)},
		{"10.6 minus pq and finite-field", "-mlkem*,sntrup*,diffie-hellman-*", v106, join(one(catalog.ReasonSSHKEXNoPQKEXOffered), curves)},
		{"10.6 plain list replaces the defaults", "mlkem768x25519-sha256,ecdh-sha2-nistp384", v106, join(one(catalog.ReasonSSHKEXMlkemHybridOffered), one(catalog.ReasonSSHKEXECDHP384Offered))},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := "Include /etc/ssh/ssh_config.d/*.conf\n"
			if tc.value != "" {
				config += "KexAlgorithms " + tc.value + "\n"
			}
			res := sshClientTarget(t, sshClientCase{files: mergeFiles(tc.version, map[string]string{sshClientMain: config})}, catalog.Pragmatic)
			if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(tc.want...)) {
				t.Fatalf("kex %v; want %v", got, want(tc.want...))
			}
			// HostKeyAlgorithms is never set here, so the defaults row is always named.
			wantConfig := want(catalog.ReasonSSHClientConfigDefaultsAssumed)
			if tc.value != "" {
				wantConfig = want(catalog.ReasonSSHClientConfigExplicitLists, catalog.ReasonSSHClientConfigDefaultsAssumed)
			}
			if got := reasonsOf(catalog.CheckSSHClientConfig, res.Target); !equal(got, wantConfig) {
				t.Fatalf("sshconfig %v; want %v", got, wantConfig)
			}
		})
	}
}

func finding(t *testing.T, res Result, reason catalog.Reason) report.Finding {
	t.Helper()
	for _, f := range res.Target.Findings {
		if f.Reason == reason {
			return f
		}
	}
	t.Fatalf("no %s row in %v", reason, reasons(res.Target))
	return report.Finding{}
}

func TestSSHClientScopedBlockEvidence(t *testing.T) {
	res := sshClientTarget(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{
		sshClientMain: "Host a\n KexAlgorithms x\n HostKeyAlgorithms y\nMatch user bob\n KexAlgorithms z\nHost *\n SendEnv LANG\n",
	})}, catalog.Pragmatic)
	observed := finding(t, res, catalog.ReasonSSHClientConfigScopedBlocksIgnored).Observed
	if observed[string(catalog.EvidenceBlocksIgnored)] != 2 || observed[string(catalog.EvidenceSettingsIgnored)] != 3 {
		t.Fatalf("observed %v", observed)
	}
}

func TestSSHClientDefaultVersionSelection(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		used  string
		found bool
	}{
		{"no package database", nil, "9.0", false},
		{"debian 9.2", debianV92, "9.2", true},
		{"arch 10.6", pacmanFiles("10.6p1-1"), "10.6", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := sshClientTarget(t, sshClientCase{files: mergeFiles(tc.files, map[string]string{sshClientMain: "# defaults\n"})}, catalog.Pragmatic)
			observed := finding(t, res, catalog.ReasonSSHClientConfigDefaultsAssumed).Observed
			if observed[string(catalog.EvidenceDefaultsVersion)] != tc.used || observed[string(catalog.EvidenceVersionDetected)] != tc.found {
				t.Fatalf("observed %v", observed)
			}
		})
	}
}

// assertSSHClientWithheld checks that nothing was graded and the target is
// an error that says why.
func assertSSHClientWithheld(t *testing.T, res Result, code codes.ErrorCode, checks ...catalog.CheckID) {
	t.Helper()
	if res.Target.Verdict != catalog.Error {
		t.Fatalf("verdict %s; findings %v errors %+v", res.Target.Verdict, reasons(res.Target), res.Target.Errors)
	}
	if len(checks) == 0 {
		checks = []catalog.CheckID{catalog.CheckSSHKEX, catalog.CheckSSHHostkeys}
	}
	for _, f := range res.Target.Findings {
		if hasCheck(checks, f.Check) {
			t.Fatalf("graded row %s escaped a partial read", f.Reason)
		}
	}
	for _, e := range res.Target.Errors {
		if e.Code == code {
			return
		}
	}
	t.Fatalf("no %s error in %+v", code, res.Target.Errors)
}

func TestSSHClientNonPlainValuesFailClosed(t *testing.T) {
	const secret = "sentinel-kex-value"
	for _, tc := range []struct {
		name, line   string
		withheldKex  bool
		withheldHost bool
	}{
		{"double quotes", `KexAlgorithms "mlkem768x25519-sha256,` + secret + `"`, true, false},
		{"single quotes", `HostKeyAlgorithms 'ssh-ed25519'`, false, true},
		{"backslash", `KexAlgorithms mlkem768x25519-sha256,\x` + secret, true, false},
		{"variable", `KexAlgorithms ${` + secret + `}`, true, false},
		{"token", `HostKeyAlgorithms %h` + secret, false, true},
		{"home reference", `KexAlgorithms ~` + secret, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The non-plain value comes first, so it is the effective one: a
			// later plain value must not rescue the withheld dimension.
			config := "Host *\n" + tc.line + "\nKexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\n"
			res := sshClientTarget(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{sshClientMain: config})}, catalog.Pragmatic)
			var withheld []catalog.CheckID
			if tc.withheldKex {
				withheld = append(withheld, catalog.CheckSSHKEX)
			}
			if tc.withheldHost {
				withheld = append(withheld, catalog.CheckSSHHostkeys)
			}
			assertSSHClientWithheld(t, res, codes.CodeParseError, withheld...)
			if got := reasonsOf(catalog.CheckSSHClientConfig, res.Target); !contains(got, string(catalog.ReasonSSHClientConfigValueUnresolved)) {
				t.Fatalf("no value_unresolved row: %v", got)
			}
			if (len(reasonsOf(catalog.CheckSSHKEX, res.Target)) == 0) != tc.withheldKex {
				t.Errorf("kex rows %v; withheld %v", reasonsOf(catalog.CheckSSHKEX, res.Target), tc.withheldKex)
			}
			if (len(reasonsOf(catalog.CheckSSHHostkeys, res.Target)) == 0) != tc.withheldHost {
				t.Errorf("hostkey rows %v; withheld %v", reasonsOf(catalog.CheckSSHHostkeys, res.Target), tc.withheldHost)
			}
			if leaks(renderAll(t, res), secret) {
				t.Fatal("directive value leaked into report output")
			}
		})
	}
}

func contains(list []string, s string) bool {
	for _, item := range list {
		if item == s {
			return true
		}
	}
	return false
}

// TestSSHClientNonPlainValueInConditionalBlockIsIgnored: a quoted value in a
// block that applies to some hosts only never reaches the global grade.
func TestSSHClientNonPlainValueInConditionalBlockIsIgnored(t *testing.T) {
	res := sshClientTarget(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{
		sshClientMain: "Host legacy\n    KexAlgorithms \"curve25519-sha256\"\n",
	})}, catalog.Pragmatic)
	if res.Target.Verdict == catalog.Error || len(res.Target.Errors) != 0 {
		t.Fatalf("verdict %s errors %+v", res.Target.Verdict, res.Target.Errors)
	}
}

func TestSSHClientNoValueLeaks(t *testing.T) {
	const secret = "sentinel-client-secret"
	config := "# " + secret + " in a comment\nHost *\n    SendEnv " + secret + "\n    ProxyCommand ssh -W %h:%p " + secret + "\n    IdentityFile /home/" + secret + "/id\n" +
		"KexAlgorithms mlkem768x25519-sha256\n"
	res := sshClientTarget(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{sshClientMain: config})}, catalog.Pragmatic)
	if leaks(renderAll(t, res), secret) {
		t.Fatal("unrelated configuration value leaked into report output")
	}
}

func TestSSHClientMalformedGradeLinesAreEvidenceNotGrades(t *testing.T) {
	config := "KexAlgorithms\nHostKeyAlgorithms ssh-ed25519 ssh-rsa\nKexAlgorithms mlkem768x25519-sha256,,x\nKexAlgorithms curve25519-sha256\n"
	res := sshClientTarget(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{sshClientMain: config})}, catalog.Pragmatic)
	var problems []string
	for _, f := range res.Target.Findings {
		if f.Reason == catalog.ReasonSSHClientConfigUnparsedDirective {
			problems = append(problems, f.Observed[string(catalog.EvidenceProblem)].(string))
		}
	}
	if strings.Join(problems, ",") != "missing_value,extra_arguments,invalid_value" {
		t.Fatalf("problems %v", problems)
	}
	if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXNoPQKEXOffered, catalog.ReasonSSHKEXWeakCurveKEXOffered)) {
		t.Fatalf("kex %v", got)
	}
}

func TestSSHClientIncludePartialReadsWithholdGrades(t *testing.T) {
	skipAsRoot(t)
	t.Run("unreadable drop-in", func(t *testing.T) {
		f := newFixture(t, mergeFiles(debianV10, map[string]string{sshClientMain: debianStockSSHConfig}))
		f.write(t, "/etc/ssh/ssh_config.d/10-secret.conf", "KexAlgorithms curve25519-sha256\n", 0)
		opt := testOptions(f, 1000)
		opt.Path = sshClientMain
		res := RunSSHClientConfig(context.Background(), opt)
		assertSSHClientWithheld(t, res, codes.CodeParseError)
		if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedRootRequired {
			t.Fatalf("unchecked %+v", res.Unchecked)
		}
	})
	t.Run("unreadable entry is unchecked only", func(t *testing.T) {
		f := newFixture(t, nil)
		f.write(t, sshClientMain, "KexAlgorithms curve25519-sha256\n", 0)
		opt := testOptions(f, 1000)
		opt.Path = sshClientMain
		res := RunSSHClientConfig(context.Background(), opt)
		if res.Target != nil || len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedRootRequired {
			t.Fatalf("target %+v unchecked %+v", res.Target, res.Unchecked)
		}
	})
}

func TestSSHClientCryptoPolicyLinkLeavingRootsIsPartial(t *testing.T) {
	f := newFixture(t, map[string]string{
		sshClientMain:                          rhelStockSSHConfig,
		"/etc/ssh/ssh_config.d/50-redhat.conf": rhelRedHatDropIn,
		"/opt/policies/openssh.txt":            "KexAlgorithms curve25519-sha256\n",
	})
	f.symlink(t, f.path("/opt/policies/openssh.txt"), policyBackEnd)
	opt := testOptions(f, 1000)
	opt.Path = sshClientMain
	res := RunSSHClientConfig(context.Background(), opt)
	assertSSHClientWithheld(t, res, codes.CodeParseError)
	if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedSymlinkEscape {
		t.Fatalf("unchecked %+v", res.Unchecked)
	}
}

func TestSSHClientMissingIncludesAreSkipped(t *testing.T) {
	res := sshClientTarget(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{
		sshClientMain: "Include /etc/ssh/ssh_config.d/*.conf\nInclude missing.conf\nInclude /etc/ssh/absent.d/*.conf\nKexAlgorithms mlkem768x25519-sha256\n",
	})}, catalog.Pragmatic)
	if res.Target.Verdict == catalog.Error || len(res.Target.Errors) != 0 || len(res.Unchecked) != 0 {
		t.Fatalf("verdict %s errors %+v unchecked %+v", res.Target.Verdict, res.Target.Errors, res.Unchecked)
	}
}

func TestSSHClientNonPlainIncludeFailsClosed(t *testing.T) {
	for _, include := range []string{`Include ~/.ssh/config.d/*`, `Include /etc/ssh/${HOME}.conf`, `Include /etc/ssh/%d.conf`, `Include '/etc/ssh/x.conf'`, `Include /etc/ssh/[ab].conf`, `Include /etc/ssh/\x.conf`} {
		t.Run(include, func(t *testing.T) {
			res := sshClientTarget(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{sshClientMain: include + "\nKexAlgorithms curve25519-sha256\n"})}, catalog.Pragmatic)
			assertSSHClientWithheld(t, res, codes.CodeParseError)
		})
	}
	// One pair of enclosing double quotes around a plain path is accepted.
	res := sshClientTarget(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{
		sshClientMain:                     `Include "/etc/ssh/ssh_config.d/10-x.conf"` + "\n",
		"/etc/ssh/ssh_config.d/10-x.conf": "KexAlgorithms mlkem768x25519-sha256\n",
	})}, catalog.Pragmatic)
	if res.Target.Verdict == catalog.Error || !contains(reasonsOf(catalog.CheckSSHKEX, res.Target), string(catalog.ReasonSSHKEXMlkemHybridOffered)) {
		t.Fatalf("quoted plain path not followed: %v %+v", reasons(res.Target), res.Target.Errors)
	}
}

func TestSSHClientIncludedFileInheritsScope(t *testing.T) {
	t.Run("include inside a conditional block is not read", func(t *testing.T) {
		res, f := sshClientRun(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{
			sshClientMain:                     "KexAlgorithms mlkem768x25519-sha256\nHost legacy\n    Include /etc/ssh/ssh_config.d/10-x.conf\n",
			"/etc/ssh/ssh_config.d/10-x.conf": "Host *\nKexAlgorithms curve25519-sha256\n",
		})}, catalog.Pragmatic)
		if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXMlkemHybridOffered)) {
			t.Fatalf("kex %v", got)
		}
		if contains(*f.opened, "/etc/ssh/ssh_config.d/10-x.conf") {
			t.Fatal("file included from a conditional block was opened")
		}
	})
	t.Run("Host and Match inside an included file do not leak out", func(t *testing.T) {
		res := sshClientTarget(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{
			sshClientMain: "Include /etc/ssh/ssh_config.d/10-x.conf\nKexAlgorithms mlkem768x25519-sha256\n",
			// The included file ends inside a conditional block.
			"/etc/ssh/ssh_config.d/10-x.conf": "Host legacy\n",
		})}, catalog.Pragmatic)
		if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXMlkemHybridOffered)) {
			t.Fatalf("kex %v", got)
		}
	})
	t.Run("a file included under Match final all only applies in the final pass", func(t *testing.T) {
		res := sshClientTarget(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{
			sshClientMain:                     "Match final all\n    Include /etc/ssh/ssh_config.d/10-x.conf\nKexAlgorithms mlkem768x25519-sha256\n",
			"/etc/ssh/ssh_config.d/10-x.conf": "KexAlgorithms curve25519-sha256\n",
		})}, catalog.Pragmatic)
		// The line after the block is still inside it (no new Host or Match),
		// so both are final values and the first one wins.
		if got := reasonsOf(catalog.CheckSSHKEX, res.Target); !equal(got, want(catalog.ReasonSSHKEXNoPQKEXOffered, catalog.ReasonSSHKEXWeakCurveKEXOffered)) {
			t.Fatalf("kex %v", got)
		}
	})
}

func TestSSHClientWorkBudgets(t *testing.T) {
	t.Run("entry over 1 MiB", func(t *testing.T) {
		f := newFixture(t, map[string]string{sshClientMain: "# " + strings.Repeat("x", 2<<20) + "\nKexAlgorithms curve25519-sha256\n"})
		opt := testOptions(f, 1000)
		opt.Path = sshClientMain
		res := RunSSHClientConfig(context.Background(), opt)
		if res.Target == nil || res.Target.Verdict != catalog.Error || len(res.Target.Findings) != 0 || res.Target.Errors[0].Code != codes.CodeParseError {
			t.Fatalf("target %+v", res.Target)
		}
	})
	t.Run("aggregate bytes across includes", func(t *testing.T) {
		files := mergeFiles(debianV10, nil)
		var main strings.Builder
		for _, name := range []string{"a", "b", "c", "d", "e"} {
			files["/etc/ssh/ssh_config.d/"+name+".conf"] = "# " + strings.Repeat("x", 300<<10) + "\n"
		}
		main.WriteString("Include /etc/ssh/ssh_config.d/*.conf\nKexAlgorithms mlkem768x25519-sha256\n")
		files[sshClientMain] = main.String()
		res := sshClientTarget(t, sshClientCase{files: files}, catalog.Pragmatic)
		assertSSHClientWithheld(t, res, codes.CodeParseError)
	})
	t.Run("include depth", func(t *testing.T) {
		files := mergeFiles(debianV10, map[string]string{sshClientMain: "Include /etc/ssh/1.conf\n"})
		for i := 1; i <= 5; i++ {
			files["/etc/ssh/"+string(rune('0'+i))+".conf"] = "Include /etc/ssh/" + string(rune('1'+i)) + ".conf\n"
		}
		files["/etc/ssh/6.conf"] = "KexAlgorithms curve25519-sha256\n"
		assertSSHClientWithheld(t, sshClientTarget(t, sshClientCase{files: files}, catalog.Pragmatic), codes.CodeParseError)
	})
	t.Run("include file count", func(t *testing.T) {
		files := mergeFiles(debianV10, map[string]string{sshClientMain: "Include /etc/ssh/ssh_config.d/*.conf\n"})
		for i := 0; i < 200; i++ {
			files["/etc/ssh/ssh_config.d/"+strings.Repeat("0", 3)+string(rune('a'+i%26))+string(rune('a'+i/26))+".conf"] = "# empty\n"
		}
		assertSSHClientWithheld(t, sshClientTarget(t, sshClientCase{files: files}, catalog.Pragmatic), codes.CodeParseError)
	})
	t.Run("invalid encoding", func(t *testing.T) {
		files := mergeFiles(debianV10, map[string]string{sshClientMain: "KexAlgorithms curve25519-sha256\x00\n"})
		assertSSHClientWithheld(t, sshClientTarget(t, sshClientCase{files: files}, catalog.Pragmatic), codes.CodeParseError)
	})
}

func TestSSHClientDetectionMetadata(t *testing.T) {
	detection := toolDetection(catalog.ToolSSHClientConfig)
	if !contains(detection.Roots, "/etc/ssh") || !contains(detection.Roots, "/etc/crypto-policies/back-ends") {
		t.Fatalf("roots %v", detection.Roots)
	}
	if !IsEntry(catalog.ToolSSHClientConfig, sshClientMain) || IsEntry(catalog.ToolSSHClientConfig, "/etc/ssh/ssh_config.d/50-redhat.conf") {
		t.Fatal("only the main file is an entry")
	}
}

// TestSSHClientLaterNonPlainValueIsOverridden: ssh takes the first value, so
// an unusual later line changes nothing and the grade stands.
func TestSSHClientLaterNonPlainValueIsOverridden(t *testing.T) {
	for _, config := range []string{
		"KexAlgorithms mlkem768x25519-sha256\nHostKeyAlgorithms ssh-mldsa44-ed25519\nKexAlgorithms \"x\"\nHostKeyAlgorithms ${H}\n",
		"Match final all\n KexAlgorithms mlkem768x25519-sha256\n HostKeyAlgorithms ssh-mldsa44-ed25519\n KexAlgorithms 'x'\n HostKeyAlgorithms %h\n",
	} {
		res := sshClientTarget(t, sshClientCase{files: mergeFiles(debianV10, map[string]string{sshClientMain: config})}, catalog.Pragmatic)
		if res.Target.Verdict != catalog.Pass || len(res.Target.Errors) != 0 {
			t.Fatalf("verdict %s errors %+v findings %v", res.Target.Verdict, res.Target.Errors, reasons(res.Target))
		}
		if contains(reasons(res.Target), string(catalog.ReasonSSHClientConfigValueUnresolved)) {
			t.Fatal("overridden non-plain value reported as unresolved")
		}
	}
}
