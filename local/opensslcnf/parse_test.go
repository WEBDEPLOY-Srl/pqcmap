// SPDX-License-Identifier: Apache-2.0

package opensslcnf

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
	"os"
	"testing"
)

func TestParseOpenSSLSystemDefault(t *testing.T) {
	obs, includes, err := Parse([]byte(".include extra.cnf\nopenssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = system_default\n[system_default]\nMinProtocol = TLSv1.2\nGroups = X25519MLKEM768:secp384r1"))
	if err != nil || len(includes) != 1 || obs.MinVersion == "" || obs.GroupsSource == "" {
		t.Fatalf("observation=%+v includes=%v err=%v", obs, includes, err)
	}
}

func TestDebianAndArchFixtures(t *testing.T) {
	for _, distro := range []string{"debian13", "arch"} {
		data, err := os.ReadFile("../../testdata/fixtures/" + distro + "/openssl.cnf")
		if err != nil {
			t.Fatal(err)
		}
		obs, includes, err := Parse(data)
		if err != nil {
			t.Errorf("%s fixture observation=%+v includes=%v err=%v", distro, obs, includes, err)
		}
		if distro == "debian13" && len(includes) != 1 {
			t.Errorf("debian include count = %d", len(includes))
		}
		if distro == "arch" && (len(includes) != 0 || obs.MinVersion != "" || obs.GroupsSource != "" || len(obs.Unresolved) != 0) {
			t.Errorf("Arch CA_default values affected TLS default selection: %+v", obs)
		}
	}
}

func TestOpenSSLPlaceholdersOutsideActiveDefaultAreIgnored(t *testing.T) {
	obs, _, err := Parse([]byte("openssl_conf = openssl_init\n[openssl_init]\nproviders = provider_sect\n[CA_default]\ncerts = $dir/certs\n"))
	if err != nil || len(obs.Unresolved) != 0 || obs.GroupsSource != "" || obs.VersionSrc != "" {
		t.Fatalf("inactive placeholder affected activation: observation=%+v err=%v", obs, err)
	}
}

func TestOpenSSLPlaceholderAndEmptyValuesInActiveDefaultAreUnresolved(t *testing.T) {
	for _, setting := range []string{"Groups = $dir/groups", "Groups ="} {
		data := []byte("openssl_conf = init\n[init]\nssl_conf = tls\n[tls]\nsystem_default = defaults\n[defaults]\n" + setting + "\n")
		obs, _, err := Parse(data)
		if err != nil || len(obs.Unresolved) == 0 || obs.GroupsSource == "" {
			t.Errorf("active OpenSSL group value not withheld: setting=%q observation=%+v err=%v", setting, obs, err)
		}
	}
}

func TestOpenSSLUnknownActiveKeyIsUnparsed(t *testing.T) {
	data := []byte("openssl_conf = init\n[init]\nssl_conf = tls\n[tls]\nsystem_default = defaults\n[defaults]\nUnknownSetting = value\n")
	obs, _, err := Parse(data)
	if err != nil || len(obs.Unparsed) == 0 {
		t.Fatalf("unknown active system-default key was ignored: observation=%+v err=%v", obs, err)
	}
}

func TestOpenSSLHeaderlessBackendIncludeKeepsActiveSection(t *testing.T) {
	_, includes, err := Parse([]byte("openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n[ssl_sect]\nsystem_default = crypto_policy\n[crypto_policy]\n.include = backend.config\n"))
	if err != nil || len(includes) != 1 || includes[0].Scope != tlsconf.ScopeSystemDefault {
		t.Fatalf("include not in active system-default context: %+v %v", includes, err)
	}
	child, _, err := ParseWithSystemDefault([]byte("TLS.MinProtocol = TLSv1.2\nGroups = X25519:ffdhe2048\nTLS.MaxProtocol = TLSv1.3\n"), "crypto_policy")
	if err != nil || child.MinVersion != catalog.VersionTLS12 || len(child.Groups) != 2 || len(child.Unparsed) != 0 {
		t.Fatalf("headerless backend not parsed as active section: %+v %v", child, err)
	}
}

func TestParseOpenSSLListSyntax(t *testing.T) {
	obs, _, err := Parse([]byte("openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = system_default\n[system_default]\nGroups = ?X25519MLKEM768:*secp384r1/secp521r1"))
	if err != nil || obs.UnknownGroups || len(obs.Groups) != 3 {
		t.Fatalf("OpenSSL group operators rejected: observation=%+v err=%v", obs, err)
	}
}

func TestOnlyActiveSystemDefaultSectionIsParsed(t *testing.T) {
	data := []byte("openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = active\n[inactive_system_default]\nGroups = X25519\n[active]\nMinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n")
	obs, _, err := Parse(data)
	if err != nil || obs.MinVersion != catalog.VersionTLS13 || len(obs.Groups) != 2 || obs.UnknownGroups {
		t.Fatalf("active OpenSSL system_default selection failed: observation=%+v err=%v", obs, err)
	}
}

func FuzzOpenSSLCnf(f *testing.F) {
	f.Add([]byte("openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = system_default\n[system_default]\nMinProtocol = TLSv1.3"))
	f.Add([]byte(string(tlsconf.OpenSSLInclude)))
	f.Fuzz(func(t *testing.T, data []byte) {
		fuzzcheck.CheckAllocations(t, data, 64, 2<<20, func() { _, _, _ = Parse(data) })
	})
}
