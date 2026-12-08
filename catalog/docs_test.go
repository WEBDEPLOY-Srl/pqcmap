// SPDX-License-Identifier: Apache-2.0
package catalog_test

import (
	"fmt"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/docs"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

var requiredCheckSections = []string{"What it checks", "How it checks it", "Why it matters", "What to do", "Results", "References"}

type serverSoftware string

const (
	serverCaddy      serverSoftware = "Caddy"
	serverNginx      serverSoftware = serverSoftware(tlsconf.SoftwareNginx)
	serverHAProxy    serverSoftware = "HAProxy"
	serverPostfix    serverSoftware = "Postfix"
	serverDovecot    serverSoftware = "Dovecot"
	serverStalwart   serverSoftware = "Stalwart"
	serverOpenSSH    serverSoftware = "OpenSSH"
	serverGo         serverSoftware = "Go servers"
	serverQUIC       serverSoftware = "QUIC"
	serverPOP3       serverSoftware = "POP3 server"
	serverLDAP       serverSoftware = "LDAP server"
	serverPostgreSQL serverSoftware = "PostgreSQL server"
	serverMySQL      serverSoftware = "MySQL server"
	serverWireGuard  serverSoftware = "WireGuard"
	serverGnuPG      serverSoftware = "GnuPG"
)

var requiredSoftwareSections = map[catalog.CheckID][]string{
	catalog.CheckSSHKEX:           {string(serverOpenSSH)},
	catalog.CheckSSHHostkeys:      {string(serverOpenSSH)},
	catalog.CheckSSHVersion:       {string(serverOpenSSH)},
	catalog.CheckQUICTransport:    {string(serverCaddy), string(serverNginx), string(serverHAProxy), string(serverGo)},
	catalog.CheckTLSCertificate:   {string(serverCaddy), string(serverNginx), string(serverHAProxy), string(serverPostfix), string(serverDovecot), string(serverStalwart), string(serverPOP3), string(serverLDAP), string(serverPostgreSQL), string(serverMySQL)},
	catalog.CheckTLSGroups:        {string(serverCaddy), string(serverNginx), string(serverHAProxy), string(serverStalwart), string(serverPostfix), string(serverDovecot), string(serverGo), string(serverQUIC), string(serverPOP3), string(serverLDAP), string(serverPostgreSQL), string(serverMySQL)},
	catalog.CheckTLSVersions:      {string(serverCaddy), string(serverNginx), string(serverHAProxy), string(serverPostfix), string(serverDovecot), string(serverStalwart), string(serverPOP3), string(serverLDAP), string(serverPostgreSQL), string(serverMySQL)},
	catalog.CheckSTARTTLSOffered:  {string(serverPostfix), string(serverDovecot), string(serverStalwart), string(serverPOP3), string(serverLDAP), string(serverPostgreSQL), string(serverMySQL)},
	catalog.CheckSSHDConfig:       {string(serverOpenSSH)},
	catalog.CheckSSHClientConfig:  {string(serverOpenSSH)},
	catalog.CheckWireGuardPSK:     {string(serverWireGuard)},
	catalog.CheckCaddyTLS:         {string(serverCaddy)},
	catalog.CheckGnuPGKeys:        {string(serverGnuPG)},
	catalog.CheckDNSSECKeys:       {"BIND", "Knot DNS", "PowerDNS"},
	catalog.CheckDNSSECDS:         {"BIND", "Knot DNS", "PowerDNS"},
	catalog.CheckDNSSECZone:       {"BIND", "Knot DNS", "PowerDNS"},
	catalog.CheckDKIMKey:          {"OpenDKIM", "Rspamd", string(serverStalwart)},
	catalog.CheckDKIMRecord:       {"OpenDKIM", "Rspamd", string(serverStalwart)},
	catalog.CheckTLSConfGroups:    {string(serverNginx), "Apache HTTP Server", string(serverHAProxy), "OpenSSL", string(serverPostfix), string(serverDovecot)},
	catalog.CheckTLSConfProtocols: {string(serverNginx), "Apache HTTP Server", string(serverHAProxy), "OpenSSL", string(serverPostfix), string(serverDovecot)},
	catalog.CheckTLSConfDHParam:   {string(serverNginx), "Apache HTTP Server", string(serverHAProxy), "OpenSSL", string(serverPostfix), string(serverDovecot)},
}

// toolOnlyReasons are declared by a subset of the tools that share their check.
var toolOnlyReasons = []catalog.Reason{catalog.ReasonTLSConfProtocolsTLS12Opportunistic}

func TestCatalogDocsConsistent(t *testing.T) {
	checkTools := map[catalog.CheckID][]catalog.Tool{}
	for _, tool := range catalog.Default.Tools {
		for _, check := range tool.Checks {
			checkTools[check.ID] = append(checkTools[check.ID], tool)
		}
	}
	for id, tools := range checkTools {
		check := tools[0].Checks[0]
		for _, candidate := range tools[0].Checks {
			if candidate.ID == id {
				check = candidate
				break
			}
		}
		name := "checks/" + string(id) + ".md"
		data, err := docs.Checks.ReadFile(name)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		text := string(data)
		var reasons []string
		for _, reason := range check.Reasons {
			reasons = append(reasons, string(reason.Code))
		}
		// A tool may declare a reason the others do not (postfix-config's
		// opportunistic TLS 1.2 row); the doc lists the union.
		for _, tool := range tools[1:] {
			other, ok := findCheck(tool, id)
			if !ok {
				continue
			}
			for _, reason := range other.Reasons {
				if !slices.Contains(reasons, string(reason.Code)) {
					reasons = append(reasons, string(reason.Code))
				}
			}
		}
		var toolIDs []catalog.ToolID
		for _, tool := range tools {
			toolIDs = append(toolIDs, tool.ID)
		}
		if err := validateCheckDoc(text, string(id), check.Title, reasons, toolIDs, requiredSoftwareSections[id]); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if err := validateCatalogReasonRows(text, id, tools, reasons); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	index, err := docs.Checks.ReadFile("checks/README.md")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateCheckIndex(string(index), checkTools); err != nil {
		t.Fatal(err)
	}
	entries, err := docs.Checks.ReadDir("checks")
	if err != nil {
		t.Fatal(err)
	}
	var filenames []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".md") && entry.Name() != "README.md" {
			filenames = append(filenames, entry.Name())
		}
	}
	if err := validateCheckFiles(filenames, checkTools); err != nil {
		t.Fatal(err)
	}
}

func validateCheckDoc(text, id, title string, reasons []string, tools []catalog.ToolID, software []string) error {
	headings := headingsOutsideFences(text, "## ")
	if !reflect.DeepEqual(headings, requiredCheckSections) {
		return fmt.Errorf("H2 headings %q; want %q", headings, requiredCheckSections)
	}
	lines := strings.Split(text, "\n")
	wantTitle := "# " + id + ": " + title
	if len(lines) < 2 || lines[0] != wantTitle {
		return fmt.Errorf("title line %q; want %q", firstLine(text), wantTitle)
	}
	if !strings.HasPrefix(lines[1], "Tool: ") || !strings.Contains(lines[1], " | Advisory action") {
		return fmt.Errorf("missing Tool/Advisory metadata line")
	}
	toolNames := strings.TrimPrefix(strings.SplitN(lines[1], " | ", 2)[0], "Tool: ")
	var gotTools []catalog.ToolID
	for _, raw := range strings.Split(toolNames, ",") {
		if name := strings.TrimSpace(raw); name != "" {
			gotTools = append(gotTools, catalog.ToolID(name))
		}
	}
	sort.Slice(gotTools, func(i, j int) bool { return gotTools[i] < gotTools[j] })
	wantTools := append([]catalog.ToolID(nil), tools...)
	sort.Slice(wantTools, func(i, j int) bool { return wantTools[i] < wantTools[j] })
	if !reflect.DeepEqual(gotTools, wantTools) {
		return fmt.Errorf("Tool line names %q; want %q", gotTools, wantTools)
	}
	if err := validateResults(text, reasons); err != nil {
		return err
	}
	gotSoftware := h3InSection(text, "What to do")
	sort.Strings(gotSoftware)
	wantSoftware := append([]string(nil), software...)
	sort.Strings(wantSoftware)
	if !reflect.DeepEqual(gotSoftware, wantSoftware) {
		return fmt.Errorf("What to do subsections %q; want %q", gotSoftware, wantSoftware)
	}
	for _, name := range software {
		section := h3Section(text, "What to do", name)
		if strings.Count(section, "```") < 2 {
			return fmt.Errorf("What to do subsection %q has no config snippet", name)
		}
	}
	return nil
}

func validateResults(text string, expected []string) error {
	section := h2Section(text, "Results")
	var got []string
	for _, heading := range headingsOutsideFences(section, "### ") {
		got = append(got, heading)
	}
	sort.Strings(got)
	want := append([]string(nil), expected...)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		return fmt.Errorf("Results reasons %q; want %q", got, want)
	}
	return nil
}

func validateCatalogReasonRows(text string, id catalog.CheckID, tools []catalog.Tool, reasons []string) error {
	for _, reasonRaw := range reasons {
		reason, err := catalog.ParseReason(reasonRaw)
		if err != nil {
			return err
		}
		section := h3Section(text, "Results", reasonRaw)
		var gotRows, wantRows []string
		var gotNotes, wantNotes []string
		for _, line := range strings.Split(section, "\n") {
			if strings.HasPrefix(line, "Catalog: ") {
				gotRows = append(gotRows, line)
			}
			if strings.HasPrefix(line, "Catalog note: ") {
				gotNotes = append(gotNotes, line)
			}
		}
		for _, tool := range tools {
			if _, ok := findCheck(tool, id); !ok {
				continue
			}
			spec, ok := catalog.ReasonFor(tool.ID, reason)
			if !ok {
				if slices.Contains(toolOnlyReasons, reason) {
					continue
				}
				return fmt.Errorf("catalog missing %s for tool %s", reason, tool.ID)
			}
			anchor := func(profile catalog.Profile) string {
				if spec.Anchors[profile] == "" {
					return "none"
				}
				return string(spec.Anchors[profile])
			}
			wantRows = append(wantRows, fmt.Sprintf("Catalog: %s pragmatic=%s@%s; cnsa=%s@%s", tool.ID, spec.Outcomes[catalog.Pragmatic], anchor(catalog.Pragmatic), spec.Outcomes[catalog.CNSA], anchor(catalog.CNSA)))
			for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
				if note := spec.Notes[profile]; note != "" {
					wantNotes = append(wantNotes, fmt.Sprintf("Catalog note: %s/%s: %s", tool.ID, profile, note))
				}
			}
		}
		sort.Strings(gotRows)
		sort.Strings(wantRows)
		sort.Strings(gotNotes)
		sort.Strings(wantNotes)
		if !reflect.DeepEqual(gotRows, wantRows) {
			return fmt.Errorf("%s catalog outcomes/anchors %q; want %q", reason, gotRows, wantRows)
		}
		if !reflect.DeepEqual(gotNotes, wantNotes) {
			return fmt.Errorf("%s catalog notes %q; want %q", reason, gotNotes, wantNotes)
		}
	}
	return nil
}

func validateCheckIndex(text string, checks map[catalog.CheckID][]catalog.Tool) error {
	rows := map[catalog.CheckID]string{}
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
		if _, ok := checks[id]; !ok {
			return fmt.Errorf("index row maps to unknown check %q", id)
		}
		if _, exists := rows[id]; exists {
			return fmt.Errorf("duplicate index row for %q", id)
		}
		linkCell := strings.TrimSpace(cells[len(cells)-2])
		wantLink := string(id) + ".md"
		if !strings.HasPrefix(linkCell, "[Guide](") || !strings.HasSuffix(linkCell, ")") || strings.TrimSuffix(strings.TrimPrefix(linkCell, "[Guide]("), ")") != wantLink {
			return fmt.Errorf("wrong guide link for %q: %q", id, linkCell)
		}
		rows[id] = wantLink
	}
	for id := range checks {
		if _, ok := rows[id]; !ok {
			return fmt.Errorf("check index missing row for %q", id)
		}
	}
	return nil
}

func validateCheckFiles(files []string, checks map[catalog.CheckID][]catalog.Tool) error {
	for _, filename := range files {
		id := catalog.CheckID(strings.TrimSuffix(filename, ".md"))
		if _, ok := checks[id]; !ok {
			return fmt.Errorf("orphan check guide %q", filename)
		}
	}
	if len(files) != len(checks) {
		return fmt.Errorf("check guide count %d; want %d", len(files), len(checks))
	}
	return nil
}

func headingsOutsideFences(text, prefix string) []string {
	var headings []string
	inFence := false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			continue
		}
		if !inFence && strings.HasPrefix(line, prefix) {
			headings = append(headings, strings.TrimPrefix(line, prefix))
		}
	}
	return headings
}

func h2Section(text, name string) string {
	var section []string
	found, inFence := false, false
	for _, line := range strings.Split(text, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			if found {
				section = append(section, line)
			}
			continue
		}
		if !inFence && strings.HasPrefix(line, "## ") {
			if found {
				break
			}
			if strings.TrimPrefix(line, "## ") == name {
				found = true
			}
			continue
		}
		if found {
			section = append(section, line)
		}
	}
	if !found {
		return ""
	}
	return strings.Join(section, "\n")
}

func h3InSection(text, parent string) []string {
	return headingsOutsideFences(h2Section(text, parent), "### ")
}

func h3Section(text, parent, name string) string {
	section := h2Section(text, parent)
	var subsection []string
	found, inFence := false, false
	for _, line := range strings.Split(section, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "```") {
			inFence = !inFence
			if found {
				subsection = append(subsection, line)
			}
			continue
		}
		if !inFence && strings.HasPrefix(line, "### ") {
			if found {
				break
			}
			if strings.TrimPrefix(line, "### ") == name {
				found = true
			}
			continue
		}
		if found {
			subsection = append(subsection, line)
		}
	}
	if !found {
		return ""
	}
	return strings.Join(subsection, "\n")
}

func findCheck(tool catalog.Tool, id catalog.CheckID) (catalog.Check, bool) {
	for _, check := range tool.Checks {
		if check.ID == id {
			return check, true
		}
	}
	return catalog.Check{}, false
}

func TestCheckDocumentationValidatorRejectsPlantedFailures(t *testing.T) {
	goodDoc := "# check.id: Example\nTool: example | Advisory action: 2\n\n## What it checks\n\n## How it checks it\n\n## Why it matters\n\n## What to do\n\n### Example software\n```text\n## not a heading\n```\n\n## Results\n\n### check.id.reason\nCatalog: example pragmatic=pass@local-policy; cnsa=warn@cnsa-1.0\n\n## References\n"
	tool := catalog.Tool{ID: catalog.ToolID("example"), Checks: []catalog.Check{{ID: catalog.CheckID("check.id"), Reasons: []catalog.ReasonSpec{{Code: catalog.Reason("check.id.reason"), Outcomes: map[catalog.Profile]catalog.Outcome{catalog.Pragmatic: catalog.Pass, catalog.CNSA: catalog.Warn}, Anchors: map[catalog.Profile]catalog.Anchor{catalog.Pragmatic: catalog.AnchorLocalPolicy, catalog.CNSA: catalog.AnchorCNSA10}}}}}}
	if err := validateCheckDoc(goodDoc, "check.id", "Example", []string{"check.id.reason"}, []catalog.ToolID{tool.ID}, []string{"Example software"}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, broken string }{
		{"missing heading", strings.Replace(goodDoc, "## Why it matters\n", "", 1)},
		{"swapped headings", strings.Replace(goodDoc, "## What it checks\n\n## How it checks it", "## How it checks it\n\n## What it checks", 1)},
		{"wrong title", strings.Replace(goodDoc, "# check.id: Example", "# check.id: Other", 1)},
		{"missing metadata", strings.Replace(goodDoc, "Tool: example | Advisory action: 2\n", "", 1)},
		{"missing reason", strings.Replace(goodDoc, "### check.id.reason\n", "", 1)},
		{"extra reason", strings.Replace(goodDoc, "## References", "### check.id.extra\n\n## References", 1)},
		{"duplicate reason", strings.Replace(goodDoc, "## References", "### check.id.reason\n\n## References", 1)},
		{"missing software subsection", strings.Replace(goodDoc, "### Example software\n```text\n## not a heading\n```\n\n", "", 1)},
		{"missing config snippet", strings.Replace(goodDoc, "```text\n## not a heading\n```", "configuration prose only", 1)},
	} {
		if err := validateCheckDoc(tc.broken, "check.id", "Example", []string{"check.id.reason"}, []catalog.ToolID{tool.ID}, []string{"Example software"}); err == nil {
			t.Errorf("%s accepted", tc.name)
		}
	}
	goodIndex := "| Check ID | Documentation |\n|---|---|\n| check.id | [Guide](check.id.md) |\n"
	if err := validateCheckIndex(goodIndex, map[catalog.CheckID][]catalog.Tool{tool.Checks[0].ID: {tool}}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		"| Check ID | Documentation |\n|---|---|\n",
		"| Check ID | Documentation |\n|---|---|\n| unknown.id | [Guide](unknown.id.md) |\n",
		goodIndex + "| check.id | [Guide](check.id.md) |\n",
		strings.Replace(goodIndex, "check.id.md", "wrong.md", 1),
	} {
		if err := validateCheckIndex(bad, map[catalog.CheckID][]catalog.Tool{tool.Checks[0].ID: {tool}}); err == nil {
			t.Errorf("bad index accepted: %q", bad)
		}
	}
	if err := validateCheckFiles([]string{"check.id.md", "orphan.md"}, map[catalog.CheckID][]catalog.Tool{tool.Checks[0].ID: {tool}}); err == nil {
		t.Fatal("orphan guide accepted")
	}
}

func TestCatalogReasonValidatorRejectsPlantedFailures(t *testing.T) {
	checkID := catalog.CheckTLSGroups
	reason := catalog.ReasonTLSGroupsDefaultHybrid
	var tools []catalog.Tool
	for _, tool := range catalog.Default.Tools {
		if _, ok := findCheck(tool, checkID); ok {
			tools = append(tools, tool)
		}
	}
	if len(tools) < 2 {
		t.Fatalf("expected multiple tools for %s; got %d", checkID, len(tools))
	}

	var doc strings.Builder
	fmt.Fprintf(&doc, "## Results\n\n### %s\n", reason)
	var wantRows, wantNotes []string
	for _, tool := range tools {
		spec, ok := catalog.ReasonFor(tool.ID, reason)
		if !ok {
			t.Fatalf("missing %s for tool %s", reason, tool.ID)
		}
		anchor := func(profile catalog.Profile) catalog.Anchor {
			if spec.Anchors[profile] == "" {
				return catalog.AnchorUnset
			}
			return spec.Anchors[profile]
		}
		row := fmt.Sprintf("Catalog: %s pragmatic=%s@%s; cnsa=%s@%s", tool.ID, spec.Outcomes[catalog.Pragmatic], anchor(catalog.Pragmatic), spec.Outcomes[catalog.CNSA], anchor(catalog.CNSA))
		wantRows = append(wantRows, row)
		fmt.Fprintf(&doc, "%s\n", row)
		for _, profile := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
			if note := spec.Notes[profile]; note != "" {
				line := fmt.Sprintf("Catalog note: %s/%s: %s", tool.ID, profile, note)
				wantNotes = append(wantNotes, line)
				fmt.Fprintf(&doc, "%s\n", line)
			}
		}
	}
	doc.WriteString("\n## References\n")
	good := doc.String()
	if err := validateCatalogReasonRows(good, checkID, tools, []string{string(reason)}); err != nil {
		t.Fatalf("valid catalog rows rejected: %v", err)
	}
	if len(wantRows) < 2 || len(wantNotes) == 0 {
		t.Fatalf("test fixture needs rows and notes: rows=%d notes=%d", len(wantRows), len(wantNotes))
	}
	broken := []struct {
		name string
		doc  string
	}{
		{"wrong outcome", strings.Replace(good, "pragmatic="+string(catalog.Pass)+"@", "pragmatic="+string(catalog.Fail)+"@", 1)},
		{"wrong anchor", strings.Replace(good, "@"+string(catalog.AnchorValsorda), "@"+string(catalog.AnchorAdvisory2), 1)},
		{"missing tool row", strings.Replace(good, wantRows[len(wantRows)-1]+"\n", "", 1)},
		{"missing catalog note", strings.Replace(good, wantNotes[0]+"\n", "", 1)},
		{"extra catalog note", strings.Replace(good, "\n## References", "\nCatalog note: unexpected entry\n\n## References", 1)},
	}
	for _, tc := range broken {
		t.Run(tc.name, func(t *testing.T) {
			if err := validateCatalogReasonRows(tc.doc, checkID, tools, []string{string(reason)}); err == nil {
				t.Fatalf("accepted planted %s", tc.name)
			}
		})
	}
}

func firstLine(text string) string {
	if at := strings.IndexByte(text, '\n'); at >= 0 {
		return text[:at]
	}
	return text
}
