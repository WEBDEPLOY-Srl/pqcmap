// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCatalogSourcesAndGuideStayInSync(t *testing.T) {
	seen := map[SourceID]bool{}
	for anchor, sourceIDs := range anchorSources {
		if anchor == AnchorUnset {
			t.Errorf("unset anchor must not have a source mapping")
		}
		if len(sourceIDs) == 0 {
			t.Errorf("anchor %q has no source", anchor)
		}
		for _, id := range sourceIDs {
			seen[id] = true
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
	for _, id := range SourceIDs {
		if listed[id] {
			t.Errorf("duplicate source ID %q", id)
		}
		listed[id] = true
		source, ok := Sources[id]
		if !ok || source.ID != id {
			t.Errorf("source %q is missing or has mismatched ID", id)
		}
		if source.Title == "" || source.Publisher == "" || source.DocumentID == "" || !sourceDateValid(source.Date) {
			t.Errorf("source %q has incomplete or non-ISO metadata", id)
		}
		if !seen[id] && !sourceDocumentCites(t, id, source) {
			t.Errorf("source %q is not cited by an anchor or check guide", id)
		}
		if strings.Count(string(guide), "| `"+string(id)+"` | ") != 1 {
			t.Errorf("catalog guide lacks exactly one row for source %q", id)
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
	if Sources[SourceCatalogPolicy].URL != "" || Sources[SourceCatalogPolicy].DocumentID != "docs/maintaining-the-catalog.md" {
		t.Errorf("local policy source = %+v; want repo-relative document ID without URL", Sources[SourceCatalogPolicy])
	}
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
		text := string(data)
		if strings.Contains(text, string(id)) || strings.Contains(text, source.DocumentID) || source.URL != "" && strings.Contains(text, source.URL) {
			return true
		}
	}
	return false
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
