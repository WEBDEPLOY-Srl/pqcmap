// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestCatalogSourcesAndGuideStayInSync(t *testing.T) {
	wantUnverified := map[SourceID]bool{SourceNSAAdvisory: true, SourceCNSA10: true}
	wantUndated := map[SourceID]bool{SourceOpenSSHPQ: true, SourceNISTCSOR: true}
	if !reflect.DeepEqual(unverifiedSources, wantUnverified) {
		t.Fatalf("unverifiedSources = %#v; want %#v", unverifiedSources, wantUnverified)
	}
	if !reflect.DeepEqual(undatedSources, wantUndated) {
		t.Fatalf("undatedSources = %#v; want %#v", undatedSources, wantUndated)
	}
	anchored := map[SourceID]bool{}
	for anchor, sourceIDs := range anchorSources {
		if anchor == AnchorUnset {
			t.Errorf("unset anchor must not have a source mapping")
		}
		if len(sourceIDs) == 0 {
			t.Errorf("anchor %q has no source", anchor)
		}
		for _, id := range sourceIDs {
			anchored[id] = true
		}
	}
	for _, anchor := range AnchorValues {
		if anchor == AnchorUnset {
			continue
		}
		if len(anchorSources[anchor]) == 0 {
			t.Errorf("anchor %q has no source mapping", anchor)
		}
	}
	guide, err := os.ReadFile(filepath.Join("..", "docs", "maintaining-the-catalog.md"))
	if err != nil {
		t.Fatal(err)
	}
	listed := map[SourceID]bool{}
	pendingStreams := map[string]bool{"B": true, "C": true, "Q": true, "D": true}
	for _, id := range SourceIDs {
		if listed[id] {
			t.Errorf("duplicate source ID %q", id)
		}
		listed[id] = true
		source, ok := Sources[id]
		if !ok || source.ID != id {
			t.Errorf("source %q is missing or has mismatched ID", id)
			continue
		}
		if source.Title == "" || source.Publisher == "" || source.DocumentID == "" {
			t.Errorf("source %q has incomplete bibliographic metadata", id)
		}
		if source.Date == "" {
			if !unverifiedSources[id] && !undatedSources[id] {
				t.Errorf("source %q has blank date without an unverified or undated status", id)
			}
		} else if !sourceDateValid(source.Date) {
			t.Errorf("source %q has non-ISO date %q", id, source.Date)
		}
		cited := anchored[id] || sourceDocumentCites(t, id, source)
		owner, pending := pendingCitation[id]
		stream := strings.SplitN(owner, ":", 2)[0]
		if pending && !pendingStreams[stream] {
			t.Errorf("source %q has unknown pending citation stream %q", id, stream)
		}
		if pending && strings.Contains(owner, ":") && strings.TrimPrefix(owner, stream+":") == "" {
			t.Errorf("source %q has an empty pending citation note", id)
		}
		if cited && pending {
			t.Errorf("source %q is cited and still pending for stream %q", id, stream)
		}
		if !cited && !pending {
			t.Errorf("source %q is uncited and has no pendingCitation owner", id)
		}
		row := "| `" + string(id) + "` | "
		if strings.Count(string(guide), row) != 1 {
			t.Errorf("catalog guide lacks exactly one row for source %q", id)
		}
		if unverifiedSources[id] && !strings.Contains(sourceTableRow(string(guide), id), "Unverified") {
			t.Errorf("unverified source %q is not marked unverified in the guide", id)
		}
		if undatedSources[id] && !strings.Contains(sourceTableRow(string(guide), id), "undated") {
			t.Errorf("undated source %q is not marked undated in the guide", id)
		}
	}
	if len(Sources) != len(SourceIDs) {
		t.Errorf("Sources has %d entries; SourceIDs has %d", len(Sources), len(SourceIDs))
	}
	for id := range Sources {
		if !listed[id] {
			t.Errorf("source map has no ordered ID for %q", id)
		}
	}
	for id := range pendingCitation {
		if !listed[id] {
			t.Errorf("pendingCitation contains unknown source %q", id)
		}
	}
	for id := range unverifiedSources {
		if !listed[id] {
			t.Errorf("unverified source set contains unknown source %q", id)
		}
	}
	for id := range undatedSources {
		if !listed[id] {
			t.Errorf("undated source set contains unknown source %q", id)
		}
	}
	if Sources[SourceCatalogPolicy].URL != "" || Sources[SourceCatalogPolicy].DocumentID != "docs/maintaining-the-catalog.md" {
		t.Errorf("local policy source = %+v; want repo-relative document ID without URL", Sources[SourceCatalogPolicy])
	}
	if !strings.Contains(strings.Join(strings.Fields(string(guide)), " "), "pendingCitation` to be empty") {
		t.Error("guide lacks the 0.3.0 pendingCitation release requirement")
	}
}

func TestAnchorSourcesMatchCatalogAuthorities(t *testing.T) {
	want := map[Anchor][]SourceID{
		AnchorAdvisory1:   {SourceNSAAdvisory},
		AnchorAdvisory2:   {SourceNSAAdvisory},
		AnchorAdvisory3:   {SourceNSAAdvisory},
		AnchorAdvisory4:   {SourceNSAAdvisory},
		AnchorAdvisory5:   {SourceNSAAdvisory},
		AnchorAdvisory6:   {SourceNSAAdvisory},
		AnchorCNSA10:      {SourceCNSA10},
		AnchorCNSA20:      {SourceCNSA20},
		AnchorIANADNSSEC:  {SourceRFC9904, SourceRFC9905, SourceRFC9906, SourceIANADNSSEC, SourceIANADS},
		AnchorLocalPolicy: {SourceCatalogPolicy},
		AnchorValsorda:    {SourceValsorda2026},
	}
	if !reflect.DeepEqual(anchorSources, want) {
		t.Fatalf("anchorSources = %#v; want %#v", anchorSources, want)
	}
}

func TestVerifiedCNSA2AndRFC10024Metadata(t *testing.T) {
	cnsa := Sources[SourceCNSA20]
	if cnsa.Title != "Announcing the Commercial National Security Algorithm Suite 2.0" || cnsa.DocumentID != "PP-22-1338, Version 1.0" || cnsa.Date != "2022-09" || !strings.Contains(cnsa.URL, "/2025/May/30/") || unverifiedSources[SourceCNSA20] {
		t.Fatalf("CNSA 2.0 posting/edition metadata = %+v; want verified May 2025 posting for PP-22-1338, September 2022, Version 1.0", cnsa)
	}
	rfc := Sources[SourceRFC10024]
	if rfc.Title != "Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3" || rfc.DocumentID != "RFC 10024" || rfc.Date != "2026-08" || unverifiedSources[SourceRFC10024] {
		t.Fatalf("RFC 10024 metadata = %+v; want RFC Editor title/date August 2026", rfc)
	}
}

func TestPendingCitationAssignments(t *testing.T) {
	want := map[SourceID]string{
		SourceRFC6376: "C", SourceRFC8301: "C", SourceRFC8463: "C",
		SourceRFC9370: "B:docs/feasibility/ikev2.md",
		SourceRFC9000: "Q", SourceRFC9001: "Q",
		SourceCycloneDX16: "D", SourceNISTCSOR: "D",
	}
	if !reflect.DeepEqual(pendingCitation, want) {
		t.Fatalf("pendingCitation = %#v; want %#v", pendingCitation, want)
	}
}

func sourceTableRow(guide string, id SourceID) string {
	for _, line := range strings.Split(guide, "\n") {
		if strings.HasPrefix(line, "| `"+string(id)+"` | ") {
			return line
		}
	}
	return ""
}

func sourceDateValid(value string) bool {
	for _, layout := range []string{"2006-01-02", "2006-01"} {
		if _, err := time.Parse(layout, value); err == nil {
			return true
		}
	}
	return false
}

func sourceDocumentCites(t *testing.T, id SourceID, source Source) bool {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join("..", "docs", "checks"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) != ".md" {
			continue
		}
		data, err := os.ReadFile(filepath.Join("..", "docs", "checks", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		references := referencesSection(string(data))
		if hasDocumentReference(references, string(id)) || hasDocumentReference(references, source.DocumentID) || source.URL != "" && strings.Contains(references, source.URL) {
			return true
		}
	}
	return false
}

func referencesSection(document string) string {
	const marker = "## References\n"
	start := strings.Index(document, marker)
	if start < 0 {
		return ""
	}
	section := document[start+len(marker):]
	if next := strings.Index(section, "\n## "); next >= 0 {
		section = section[:next]
	}
	return section
}

func hasDocumentReference(text, reference string) bool {
	if reference == "" {
		return false
	}
	for offset := 0; offset < len(text); {
		index := strings.Index(text[offset:], reference)
		if index < 0 {
			return false
		}
		start := offset + index
		end := start + len(reference)
		leftOK := start == 0 || !asciiWord(text[start-1])
		rightOK := end == len(text) || !asciiWord(text[end])
		if leftOK && rightOK {
			return true
		}
		offset = end
	}
	return false
}

func asciiWord(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' || value >= '0' && value <= '9'
}

func TestReferenceMatcherUsesReferenceSectionAndWordBoundaries(t *testing.T) {
	document := "RFC 4253 in body\n\n## References\n[RFC 4253](https://www.rfc-editor.org/rfc/rfc4253.html)\n"
	refs := referencesSection(document)
	if hasDocumentReference(referencesSection("RFC 4253 only in body\n"), "RFC 4253") {
		t.Fatal("body text counted as a source citation")
	}
	if !hasDocumentReference(refs, "RFC 4253") {
		t.Fatal("reference section citation not found")
	}
	if hasDocumentReference("RFC 42530", "RFC 4253") {
		t.Fatal("partial document identifier counted as a citation")
	}
}

func TestTypedSourceIDParser(t *testing.T) {
	for _, source := range SourceIDs {
		got, err := ParseSourceID(string(source))
		if err != nil || got != source {
			t.Errorf("ParseSourceID(%q) = %q, %v", source, got, err)
		}
	}
	if _, err := ParseSourceID("unknown-source"); err == nil {
		t.Fatal("ParseSourceID accepted an unknown value")
	}
}
