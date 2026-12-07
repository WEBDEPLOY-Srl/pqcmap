// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type selectorFixtureFiles struct {
	dir    string
	mu     sync.Mutex
	opened []string
}

func (f *selectorFixtureFiles) Open(path string, _ []string) (*os.File, string, Reason, error) {
	f.mu.Lock()
	f.opened = append(f.opened, path)
	f.mu.Unlock()
	full := filepath.Join(f.dir, strings.TrimPrefix(path, "/"))
	file, err := os.Open(full)
	if err != nil {
		return nil, "", ReasonNotFound, err
	}
	return file, full, ReasonNone, nil
}
func (f *selectorFixtureFiles) Glob(string, []string) GlobResult {
	return GlobResult{Matches: []string{}}
}

func TestDKIMSelectorMetadataParsers(t *testing.T) {
	domain, selector, keyTable, err := OpenDKIMConfig([]byte("Domain example.org\nSelector mail2026\nKeyTable file:/etc/opendkim/KeyTable\n"))
	if err != nil || domain != "example.org" || selector != "mail2026" || keyTable != "file:/etc/opendkim/KeyTable" {
		t.Fatalf("OpenDKIM config: %q %q %q %v", domain, selector, keyTable, err)
	}
	open, err := OpenDKIMKeyTable([]byte("mail *@example.org:mail2026:/etc/opendkim/private.key\n"))
	if err != nil || len(open) != 1 || open[0] != (DKIMSelector{Domain: "example.org", Selector: "mail2026"}) {
		t.Fatalf("OpenDKIM table: %+v %v", open, err)
	}
	multilabel, err := OpenDKIMKeyTable([]byte("mail *@example.org:mail2026.prod:/etc/opendkim/private.key\n"))
	if err != nil || len(multilabel) != 1 || multilabel[0].Selector != "mail2026.prod" {
		t.Fatalf("multi-label selector: %+v %v", multilabel, err)
	}
	rspamd, err := RspamdUCL([]byte("domain {\n example.org {\n selector = \"mail2026\";\n }\n}\n"))
	if err != nil || len(rspamd) != 1 || rspamd[0].Domain != "example.org" || rspamd[0].Selector != "mail2026" {
		t.Fatalf("Rspamd: %+v %v", rspamd, err)
	}
	stalwart, err := StalwartTOML([]byte("[signature.example]\ndomain = \"example.org\"\nselector = \"mail2026\"\n"))
	if err != nil || len(stalwart) != 1 || stalwart[0].Domain != "example.org" || stalwart[0].Selector != "mail2026" {
		t.Fatalf("Stalwart: %+v %v", stalwart, err)
	}
	if _, err := OpenDKIMKeyTable([]byte(strings.Repeat("x", dkimConfigBytes+1))); !errors.Is(err, ErrDKIMConfigCap) {
		t.Fatalf("oversize OpenDKIM table error=%v", err)
	}
}

func TestDKIMSelectorDiscoveryReportsUnresolvedAndRestrictedInputs(t *testing.T) {
	fixtures := map[string]string{
		"etc/opendkim.conf": "Domain file:/etc/opendkim/domains\nSelector mail\nKeyTable " + "ld" + "ap://directory.example\n",
	}
	dir := t.TempDir()
	for path, data := range fixtures {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := &selectorFixtureFiles{dir: dir}
	selectors, issues, _ := DiscoverDKIMSelectorConfig(f)
	if len(selectors) != 0 {
		t.Fatalf("unresolved values became selectors: %+v", selectors)
	}
	var unresolved int
	for _, issue := range issues {
		if issue.Reason == report.UncheckedValueUnresolved {
			unresolved++
		}
	}
	if unresolved != 2 {
		t.Fatalf("unresolved issues=%+v", issues)
	}
	for _, opened := range f.opened {
		if opened == "/etc/secret" || strings.Contains(opened, "ld"+"ap") {
			t.Fatalf("external KeyTable opened: %q", opened)
		}
	}
	if _, ok := openDKIMTablePath("file:/etc/secret/KeyTable"); ok {
		t.Fatal("accepted KeyTable outside approved roots")
	}
}

func TestOpenDKIMDomainCommaListSplitsAndReportsInvalidEntry(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "etc/opendkim.conf")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("Domain a.example.org,b.example.org,bad_domain\nSelector mail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	discovery := DiscoverDKIMSelectorDetails(&selectorFixtureFiles{dir: dir})
	if len(discovery.Selectors) != 2 || discovery.Selectors[0] != (DKIMSelector{Domain: "a.example.org", Selector: "mail"}) || discovery.Selectors[1] != (DKIMSelector{Domain: "b.example.org", Selector: "mail"}) {
		t.Fatalf("selectors=%+v", discovery.Selectors)
	}
	if len(discovery.Domains) != 2 || discovery.Domains[0] != "a.example.org" || discovery.Domains[1] != "b.example.org" {
		t.Fatalf("domains=%v", discovery.Domains)
	}
	if len(discovery.Issues) != 1 || discovery.Issues[0].Reason != report.UncheckedValueUnresolved {
		t.Fatalf("invalid Domain entry not reported: %+v", discovery.Issues)
	}
}

func TestOpenDKIMDomainCommaListKeepsValidEntriesBesideDynamicValue(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "etc/opendkim.conf")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("Domain a.example.org,%{d},b.example.org\nSelector mail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	discovery := DiscoverDKIMSelectorDetails(&selectorFixtureFiles{dir: dir})
	if len(discovery.Selectors) != 2 || len(discovery.Domains) != 2 {
		t.Fatalf("valid Domain members lost: %+v", discovery)
	}
	if len(discovery.Issues) != 1 || discovery.Issues[0].Reason != report.UncheckedValueUnresolved {
		t.Fatalf("dynamic Domain member not reported: %+v", discovery.Issues)
	}
}

func TestOpenDKIMDomainCSLCommaListAllowsSpacesAndTrailingComma(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "etc/opendkim.conf")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("Domain csl:a.example.org, b.example.org,\nSelector mail\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	discovery := DiscoverDKIMSelectorDetails(&selectorFixtureFiles{dir: dir})
	want := []DKIMSelector{{Domain: "a.example.org", Selector: "mail"}, {Domain: "b.example.org", Selector: "mail"}}
	if len(discovery.Selectors) != len(want) || discovery.Selectors[0] != want[0] || discovery.Selectors[1] != want[1] {
		t.Fatalf("selectors=%+v, want %+v", discovery.Selectors, want)
	}
	if len(discovery.Domains) != 2 || discovery.Domains[0] != "a.example.org" || discovery.Domains[1] != "b.example.org" || len(discovery.Issues) != 0 {
		t.Fatalf("domains=%v issues=%+v", discovery.Domains, discovery.Issues)
	}
}

func TestOpenDKIMSelectorInvalidValueHasAccurateNote(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "etc/opendkim.conf")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("Domain example.org\nSelector s..1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	discovery := DiscoverDKIMSelectorDetails(&selectorFixtureFiles{dir: dir})
	if len(discovery.Issues) != 1 || discovery.Issues[0].Reason != report.UncheckedValueUnresolved || discovery.Issues[0].Detail != "OpenDKIM Selector is invalid" {
		t.Fatalf("issues=%+v", discovery.Issues)
	}
}

func TestDKIMSelectorDiscoveryPreservesWalkReason(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "opendkim.conf")
	if err := os.WriteFile(conf, []byte("Domain example.org\nSelector mail\nKeyTable file:/etc/opendkim/KeyTable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	f := selectorReasonFiles{reason: ReasonRootRequired, conf: conf}
	_, issues, truncated := DiscoverDKIMSelectorConfig(f)
	if truncated {
		t.Fatalf("root_required was incorrectly reported as truncated: %+v", issues)
	}
	if len(issues) != 1 {
		t.Fatalf("root_required produced extra issues: %+v", issues)
	}
	for _, issue := range issues {
		if issue.Subject == "/etc/opendkim/KeyTable" && issue.Reason == report.UncheckedRootRequired && issue.Detail == "blocked component: rerun with sudo" {
			return
		}
	}
	t.Fatalf("root-required detail lost: %+v", issues)
}

func TestDKIMSelectorDiscoveryReportsDynamicValues(t *testing.T) {
	dir := t.TempDir()
	fixtures := map[string]string{
		"etc/opendkim.conf":                    "Domain list:/etc/opendkim/domains\nSelector default\n",
		"etc/rspamd/local.d/dkim_signing.conf": "selector = \"global\";\nuse_domain = true;\n",
		"opt/stalwart/etc/config.toml":         "[signature.example]\ndomain = \"%{domain}%\"\nselector = \"%{selector}%\"\n",
	}
	for path, data := range fixtures {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	selectors, issues, _ := DiscoverDKIMSelectorConfig(&selectorFixtureFiles{dir: dir})
	if len(selectors) != 0 {
		t.Fatalf("dynamic values became selectors: %+v", selectors)
	}
	seen := map[string]bool{}
	for _, issue := range issues {
		if issue.Reason == report.UncheckedValueUnresolved {
			seen[issue.Subject] = true
		}
	}
	for _, path := range []string{"/etc/opendkim.conf", "/etc/rspamd/local.d/dkim_signing.conf", "/opt/stalwart/etc/config.toml"} {
		if !seen[path] {
			t.Errorf("missing value_unresolved for %s; issues=%+v", path, issues)
		}
	}
	if !ValidDKIMSelector("s1.prod") || ValidDKIMSelector("s..prod") {
		t.Fatal("multi-label selector parser mismatch")
	}
}

func TestDKIMSelectorDiscoveryKeepsConfiguredDomainsWithoutSelectors(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "etc/opendkim.conf")
	if err := os.MkdirAll(filepath.Dir(configPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(configPath, []byte("Domain example.org\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	discovery := DiscoverDKIMSelectorDetails(&selectorFixtureFiles{dir: dir})
	if len(discovery.Selectors) != 0 || len(discovery.Domains) != 1 || discovery.Domains[0] != "example.org" {
		t.Fatalf("selector discovery=%+v", discovery)
	}
}

type selectorReasonFiles struct {
	reason Reason
	conf   string
	err    error
	detail string
}

func (f selectorReasonFiles) Open(path string, _ []string) (*os.File, string, Reason, error) {
	if path == "/etc/opendkim.conf" {
		file, err := os.Open(f.conf)
		return file, f.conf, ReasonNone, err
	}
	if path != "/etc/opendkim/KeyTable" {
		return nil, "", ReasonNotFound, os.ErrNotExist
	}
	detail := f.detail
	if detail == "" {
		detail = "blocked component: rerun with sudo"
	}
	err := f.err
	if err == nil {
		err = os.ErrPermission
	}
	return nil, "", f.reason, &PathError{Path: path, Component: "blocked component", Reason: f.reason, Detail: detail, Err: err}
}
func (selectorReasonFiles) Glob(string, []string) GlobResult { return GlobResult{} }

func TestDKIMSelectorReadErrorsKeepTheirReasonWithoutTruncation(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "opendkim.conf")
	if err := os.WriteFile(conf, []byte("Domain example.org\nSelector mail\nKeyTable file:/etc/opendkim/KeyTable\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		reason Reason
		err    error
		detail string
	}{
		{name: "root-required", reason: ReasonRootRequired, err: os.ErrPermission, detail: "blocked component: rerun with sudo"},
		{name: "other-read-error", reason: ReasonUnreachable, err: errors.New("disk read failed"), detail: "disk read failed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			files := selectorReasonFiles{reason: tc.reason, conf: conf, err: tc.err, detail: tc.detail}
			_, issues, truncated := DiscoverDKIMSelectorConfig(files)
			if truncated || len(issues) != 1 || issues[0].Reason != report.UncheckedReason(tc.reason) || issues[0].Detail != tc.detail {
				t.Fatalf("truncated=%v issues=%+v", truncated, issues)
			}
		})
	}
}

func TestDiscoverDKIMSelectorsNeverOpensPrivateKey(t *testing.T) {
	dir := t.TempDir()
	fixtures := map[string]string{
		"etc/opendkim.conf":                    "Domain example.org\nSelector default\nKeyTable file:/etc/opendkim/KeyTable\n",
		"etc/opendkim/KeyTable":                "mail *@example.org:mail2026:/etc/opendkim/private.key\n",
		"etc/rspamd/local.d/dkim_signing.conf": "domain {\n example.org {\n selector = \"rspamd1\";\n }\n}\n",
		"opt/stalwart/etc/config.toml":         "[signature.example]\ndomain = \"example.org\"\nselector = \"stalwart1\"\n",
	}
	for path, data := range fixtures {
		full := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := &selectorFixtureFiles{dir: dir}
	selectors, truncated := DiscoverDKIMSelectors(f)
	if truncated {
		t.Fatal("unexpected selector discovery truncation")
	}
	if len(selectors) != 4 {
		t.Fatalf("selectors=%+v", selectors)
	}
	for _, path := range f.opened {
		if strings.Contains(path, "private.key") {
			t.Fatalf("opened private-key path %q", path)
		}
	}
}

func FuzzOpenDKIMKeyTable(f *testing.F) {
	f.Add([]byte("mail example.org:selector:/etc/opendkim/key\n"))
	f.Add([]byte("bad"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > dkimConfigBytes {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 32, 4<<20, func() { _, err = OpenDKIMKeyTable(b) })
		if err != nil && !errors.Is(err, ErrDKIMConfigCap) {
			t.Fatalf("untyped parser error: %v", err)
		}
	})
}
func FuzzRspamdUCL(f *testing.F) {
	f.Add([]byte("domain {\n example.org {\n selector = \"s2\";\n }\n}\n"))
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > dkimConfigBytes {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 32, 4<<20, func() { _, err = RspamdUCL(b) })
		if err != nil && !errors.Is(err, ErrDKIMConfigCap) && !errors.Is(err, ErrDKIMConfigInvalid) {
			t.Fatalf("untyped parser error: %v", err)
		}
	})
}

func FuzzOpenDKIMConfig(f *testing.F) {
	f.Add([]byte("Domain example.org\nSelector mail\nKeyTable file:/etc/opendkim/KeyTable\n"))
	f.Add([]byte("bad"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > dkimConfigBytes {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 32, 4<<20, func() { _, _, _, err = OpenDKIMConfig(b) })
		if err != nil && !errors.Is(err, ErrDKIMConfigCap) {
			t.Fatalf("untyped OpenDKIM config error: %T %v", err, err)
		}
	})
}

func FuzzStalwartTOML(f *testing.F) {
	f.Add([]byte("[signature.example]\ndomain = \"example.org\"\nselector = \"mail\"\n"))
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > dkimConfigBytes {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 32, 4<<20, func() { _, err = StalwartTOML(b) })
		if err != nil && !errors.Is(err, ErrDKIMConfigCap) && !errors.Is(err, ErrDKIMConfigInvalid) {
			t.Fatalf("untyped Stalwart parser error: %T %v", err, err)
		}
	})
}
