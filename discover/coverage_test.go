// SPDX-License-Identifier: Apache-2.0
package discover

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

func coverageDoc(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "docs", "coverage.md"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestCoverageDocListsEveryRowSourceReasonAndNote(t *testing.T) {
	doc := coverageDoc(t)
	open := make(map[catalog.CoverageProtocol]bool)
	for _, row := range catalog.OpenGaps() {
		open[row.Protocol] = true
		ports := "none"
		if len(row.Ports) > 0 {
			parts := make([]string, len(row.Ports))
			for i, p := range row.Ports {
				parts[i] = fmt.Sprint(p)
			}
			ports = strings.Join(parts, ", ")
		}
		line := fmt.Sprintf("| `%s` | %s | `%s` | `%s` |", row.Protocol, ports, row.Transport, row.Reason)
		if !strings.Contains(doc, line) {
			t.Errorf("docs/coverage.md lacks the row %q", line)
		}
	}
	for _, row := range catalog.CoverageRows {
		if !open[row.Protocol] && strings.Contains(doc, fmt.Sprintf("| `%s` |", row.Protocol)) {
			t.Errorf("docs/coverage.md still lists closed protocol %s", row.Protocol)
		}
	}
	for _, s := range catalog.CoverageSources {
		if !strings.Contains(doc, "| `"+string(s)+"` |") {
			t.Errorf("docs/coverage.md lacks source %s", s)
		}
	}
	for _, r := range catalog.SkippedReasons {
		if !strings.Contains(doc, "| `"+string(r)+"` |") {
			t.Errorf("docs/coverage.md lacks skip reason %s", r)
		}
	}
	for _, p := range catalog.SupportedProtocols() {
		if !strings.Contains(doc, "`"+string(p)+"`") {
			t.Errorf("docs/coverage.md lacks supported protocol %s", p)
		}
	}
	for _, n := range CoverageNotes {
		if !strings.Contains(doc, "- "+n+"\n") {
			t.Errorf("docs/coverage.md lacks note %q", n)
		}
	}
}

func TestDiscoveryDocStatesTheNarrowedGuarantee(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "docs", "discovery.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(data)
	for _, phrase := range []string{
		"no symlink is followed to a location outside the approved roots",
		"no special file is opened in a way that blocks or acts",
		"can influence which file is read, which is equivalent to writing content there directly",
		"unsafe --allow-root DIR: <component> is group/other-writable",
		"root <dir> is a symlink; pass --allow-root <target>",
		string(ReasonChangedDuringWalk),
		"Scan only systems you own or are authorised to test.",
	} {
		if !strings.Contains(doc, phrase) {
			t.Errorf("docs/discovery.md lacks %q", phrase)
		}
	}
}
