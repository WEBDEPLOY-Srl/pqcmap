// SPDX-License-Identifier: Apache-2.0
package catalog_test

import (
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/docs"
)

func TestCatalogDocsConsistent(t *testing.T) {
	checkIDs := map[catalog.CheckID]bool{}
	for _, tool := range catalog.Default.Tools {
		for _, check := range tool.Checks {
			checkIDs[check.ID] = true
			name := "checks/" + string(check.ID) + ".md"
			data, err := docs.Checks.ReadFile(name)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			var reasons []string
			for _, reason := range check.Reasons {
				reasons = append(reasons, string(reason.Code))
			}
			if err := validateCheckDoc(string(data), string(check.ID), check.Title, reasons); err != nil {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
	index, err := docs.Checks.ReadFile("checks/README.md")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateCheckIndex(string(index), checkIDs); err != nil {
		t.Fatal(err)
	}
}

func validateCheckDoc(text, id, title string, reasons []string) error {
	wantHeadings := []string{"What it checks", "How it checks it", "Why it matters", "What to do", "Results", "References"}
	var gotHeadings []string
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "## ") {
			gotHeadings = append(gotHeadings, strings.TrimPrefix(line, "## "))
		}
	}
	if !reflect.DeepEqual(gotHeadings, wantHeadings) {
		return fmt.Errorf("H2 headings %q; want %q", gotHeadings, wantHeadings)
	}
	lines := strings.Split(text, "\n")
	wantTitle := "# " + id + ": " + title
	if len(lines) < 2 || lines[0] != wantTitle {
		return fmt.Errorf("title line %q; want %q", firstLine(text), wantTitle)
	}
	if !strings.HasPrefix(lines[1], "Tool: ") || !strings.Contains(lines[1], " | Advisory action") {
		return fmt.Errorf("missing Tool/Advisory metadata line")
	}
	resultsStart := strings.Index(text, "## Results\n")
	if resultsStart < 0 {
		return fmt.Errorf("missing Results section")
	}
	remainder := text[resultsStart+len("## Results\n"):]
	if resultsEnd := strings.Index(remainder, "\n## "); resultsEnd >= 0 {
		remainder = remainder[:resultsEnd]
	}
	var gotReasons []string
	for _, line := range strings.Split(remainder, "\n") {
		if strings.HasPrefix(line, "### ") {
			gotReasons = append(gotReasons, strings.TrimPrefix(line, "### "))
		}
	}
	sort.Strings(gotReasons)
	wantReasons := append([]string(nil), reasons...)
	sort.Strings(wantReasons)
	if !reflect.DeepEqual(gotReasons, wantReasons) {
		return fmt.Errorf("Results reasons %q; want %q", gotReasons, wantReasons)
	}
	return nil
}

func validateCheckIndex(text string, checks map[catalog.CheckID]bool) error {
	rows := map[catalog.CheckID]bool{}
	for _, line := range strings.Split(text, "\n") {
		if !strings.HasPrefix(line, "| ") {
			continue
		}
		cells := strings.Split(line, "|")
		if len(cells) < 3 {
			continue
		}
		id := catalog.CheckID(strings.TrimSpace(cells[1]))
		if id == "Check ID" || strings.Trim(string(id), "-: ") == "" {
			continue
		}
		if !checks[id] {
			return fmt.Errorf("index row maps to unknown check %q", id)
		}
		if rows[id] {
			return fmt.Errorf("duplicate index row for %q", id)
		}
		rows[id] = true
	}
	for id := range checks {
		if !rows[id] {
			return fmt.Errorf("check index missing row for %q", id)
		}
	}
	return nil
}

func firstLine(text string) string {
	if at := strings.IndexByte(text, '\n'); at >= 0 {
		return text[:at]
	}
	return text
}

func TestCheckDocumentationValidatorRejectsPlantedFailures(t *testing.T) {
	goodDoc := "# check.id: Example\nTool: example | Advisory action: 2\n\n## What it checks\n\n## How it checks it\n\n## Why it matters\n\n## What to do\n\n## Results\n\n### check.id.reason\n\n## References\n"
	if err := validateCheckDoc(goodDoc, "check.id", "Example", []string{"check.id.reason"}); err != nil {
		t.Fatal(err)
	}
	missingHeading := strings.Replace(goodDoc, "## Why it matters\n", "", 1)
	if err := validateCheckDoc(missingHeading, "check.id", "Example", []string{"check.id.reason"}); err == nil {
		t.Fatal("missing heading accepted")
	}
	missingReason := strings.Replace(goodDoc, "### check.id.reason\n", "", 1)
	if err := validateCheckDoc(missingReason, "check.id", "Example", []string{"check.id.reason"}); err == nil {
		t.Fatal("missing reason accepted")
	}
	if err := validateCheckIndex("| Check ID | Title |\n|---|---|\n", map[catalog.CheckID]bool{"check.id": true}); err == nil {
		t.Fatal("missing index row accepted")
	}
}
