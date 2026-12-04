// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var privateIPv4 = regexp.MustCompile(`(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})`)
var privateIPv6 = regexp.MustCompile(`(?i)\bfd[0-9a-f]{2}(?::[0-9a-f]{0,4}){1,7}\b`)
var domainToken = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\b`)

func TestSourcePolicy(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	allowedTLS := filepath.ToSlash(filepath.Join("probe", "tlsprobe", "tlsprobe.go"))
	compiledChecks := strings.Contains(string(mustRead(t, filepath.Join(root, "go.mod"))), "require ")
	if compiledChecks {
		t.Fatal("core module must not declare third-party dependencies")
	}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if strings.HasPrefix(entry.Name(), ".") && entry.Name() != ".woodpecker" {
				return filepath.SkipDir
			}
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		content := string(data)
		if privateIPv4.Match(data) || privateIPv6.Match(data) {
			t.Errorf("private address in tracked source: %s", rel)
		}
		for _, match := range domainToken.FindAllString(content, -1) {
			if !publicDomainAllowed(strings.ToLower(match)) {
				t.Errorf("unapproved domain in tracked source: %s", rel)
			}
		}
		if strings.HasSuffix(rel, ".go") {
			if !strings.HasPrefix(content, "// SPDX-License-Identifier: Apache-2.0") {
				t.Errorf("missing SPDX header: %s", rel)
			}
			if strings.Contains(content, "Insecure"+"SkipVerify") && rel != allowedTLS {
				t.Errorf("InsecureSkipVerify outside TLS probe: %s", rel)
			}
			if strings.Contains(content, "os/"+"exec") {
				t.Errorf("os/exec is forbidden: %s", rel)
			}
			if strings.Contains(content, "net/"+"http") {
				t.Errorf("HTTP client import is forbidden: %s", rel)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func publicDomainAllowed(domain string) bool {
	for _, allowed := range []string{"example.org", "example.com", "example.net", "invalid", "github.com", "json-schema.org", "openssh.com", "libssh.org", "apache.org", "datatracker.ietf.org"} {
		if domain == allowed || strings.HasSuffix(domain, "."+allowed) {
			return true
		}
	}
	return domain == "git.webdeploy.it"
}

func TestPublicDomainAllowlist(t *testing.T) {
	for _, domain := range []string{"example.org", "api.example.com", "host.invalid", "github.com", "json-schema.org", "openssh.com", "libssh.org", "www.apache.org", "datatracker.ietf.org", "git.webdeploy.it"} {
		if !publicDomainAllowed(domain) {
			t.Errorf("approved domain rejected: %s", domain)
		}
	}
	for _, domain := range []string{"service.example.dev", "host.private.test"} {
		if publicDomainAllowed(domain) {
			t.Errorf("unapproved domain accepted: %s", domain)
		}
	}
}

func TestPrivateAddressPatternsCoverSharedAndULA(t *testing.T) {
	shared := "100." + "64.0.0.0/10"
	ula := "fd" + "00::1"
	if !privateIPv4.MatchString(shared) {
		t.Fatal("shared address range not detected")
	}
	if !privateIPv6.MatchString(ula) {
		t.Fatal("ULA address not detected")
	}
}

func TestApacheLicenseTextIsUnmodified(t *testing.T) {
	data := mustRead(t, filepath.Join("..", "..", "LICENSE"))
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != "074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff" {
		t.Fatalf("LICENSE hash %s", got)
	}
}

func TestGoldenReportsContainNoSecrets(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	files, err := filepath.Glob(filepath.Join(root, "testdata", "golden", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("golden reports: %v", err)
	}
	privateKey := regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	longBase64 := regexp.MustCompile(`[A-Za-z0-9+/]{45,}={0,2}`)
	for _, name := range files {
		data := mustRead(t, name)
		if privateKey.Match(data) {
			t.Errorf("private key marker in %s", name)
		}
		var document any
		if err := json.Unmarshal(data, &document); err != nil {
			t.Errorf("invalid JSON %s: %v", name, err)
			continue
		}
		walkStrings(document, "", func(key, value string) {
			if key != "sha256" && longBase64.MatchString(value) {
				t.Errorf("long base64 value outside fingerprint in %s", name)
			}
		})
	}
}

func walkStrings(value any, key string, visit func(string, string)) {
	switch v := value.(type) {
	case map[string]any:
		for childKey, child := range v {
			walkStrings(child, childKey, visit)
		}
	case []any:
		for _, child := range v {
			walkStrings(child, key, visit)
		}
	case string:
		visit(key, v)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}
