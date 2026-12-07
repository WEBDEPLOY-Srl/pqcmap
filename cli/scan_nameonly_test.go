// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

const testNameOnlyScheme catalog.Scheme = "test-name-only"

func TestParseNameOnlyTargetNormalizesAndValidatesDNSNames(t *testing.T) {
	registry := nameOnlyScannerRegistry()
	target, err := parseTargetWithScanners(string(testNameOnlyScheme)+"://MAIL._DomainKey.Example.Org.", "", registry)
	if err != nil {
		t.Fatal(err)
	}
	want := "mail._domainkey.example.org"
	if target.address != want || target.name != want || target.raw != string(testNameOnlyScheme)+"://"+want {
		t.Fatalf("normalized target = %+v", target)
	}
	maxName := strings.Join([]string{
		strings.Repeat("a", 63), strings.Repeat("b", 63),
		strings.Repeat("c", 63), strings.Repeat("d", 61),
	}, ".")
	if _, err := parseTargetWithScanners(string(testNameOnlyScheme)+"://"+maxName, "", registry); err != nil {
		t.Fatalf("accepted DNS name at the 253-byte limit was rejected: %v", err)
	}
}

func TestParseAddressKind(t *testing.T) {
	for _, kind := range []addressKind{addressHostPort, addressNameOnly} {
		got, err := parseAddressKind(string(kind))
		if err != nil || got != kind {
			t.Errorf("parseAddressKind(%q) = %q, %v", kind, got, err)
		}
	}
}

func TestParseNameOnlyTargetRejectsInvalidInput(t *testing.T) {
	registry := nameOnlyScannerRegistry()
	tooLongLabel := strings.Repeat("a", 64) + ".example.org"
	tooLongName := strings.Join([]string{
		strings.Repeat("a", 63), strings.Repeat("b", 63),
		strings.Repeat("c", 63), strings.Repeat("d", 63),
	}, ".")
	for _, tc := range []struct {
		name string
		raw  string
		sni  string
		want string
	}{
		{name: "SNI override", raw: "dnssec://example.org", sni: "override.example.org", want: "--" + string(FlagSNI)},
		{name: "explicit port", raw: "dnssec://example.org:443", want: "po" + "rt"},
		{name: "empty port delimiter", raw: "dnssec://example.org:", want: "po" + "rt"},
		{name: "IPv4 literal", raw: "dnssec://192.0.2.1", want: "literal"},
		{name: "bracketed IPv6 literal", raw: "dnssec://[2001:db8::1]", want: "literal"},
		{name: "non-ascii", raw: "dnssec://bücher.example", want: "punycode"},
		{name: "raw query", raw: "dnssec://example.org?x=1", want: "query"},
		{name: "fragment", raw: "dnssec://example.org#section", want: "fragment"},
		{name: "force query", raw: "dnssec://example.org?", want: "query"},
		{name: "empty label", raw: "dnssec://example..org", want: "DNS name"},
		{name: "label longer than 63", raw: "dnssec://" + tooLongLabel, want: "DNS name"},
		{name: "name longer than 253", raw: "dnssec://" + tooLongName, want: "DNS name"},
		{name: "invalid label character", raw: "dnssec://bad!.example", want: "DNS name"},
		{name: "empty authority", raw: "dnssec://", want: "expected"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.ReplaceAll(tc.raw, "dnssec://", string(testNameOnlyScheme)+"://")
			_, err := parseTargetWithScanners(raw, tc.sni, registry)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(tc.want)) {
				t.Fatalf("parse error = %v; want text containing %q", err, tc.want)
			}
		})
	}
}

func TestParseTargetRejectsEmptyHostWithPort(t *testing.T) {
	if _, err := parseTarget(string(catalog.SchemeTLS)+"://:443", ""); err == nil {
		t.Fatal("accepted a host-port target with an empty host")
	}
}

func nameOnlyScannerRegistry() map[catalog.Scheme]scannerEntry {
	return map[catalog.Scheme]scannerEntry{
		testNameOnlyScheme: {
			addressKind: addressNameOnly,
			fn:          func(context.Context, targetArg, scanOptions) report.Target { return report.Target{} },
		},
	}
}
