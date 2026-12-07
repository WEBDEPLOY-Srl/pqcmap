// SPDX-License-Identifier: Apache-2.0
package report

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
)

func TestParseFormat(t *testing.T) {
	for raw, want := range map[string]Format{"text": FormatText, "json": FormatJSON, "markdown": FormatMarkdown, "prom": FormatPrometheus, string(FormatCBOM): FormatCBOM} {
		got, err := ParseFormat(raw)
		if err != nil || got != want {
			t.Errorf("ParseFormat(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	if _, err := ParseFormat("invalid-format"); err == nil {
		t.Fatal("unknown format accepted")
	}
}

func TestPromContainsOneActiveVerdictPerTargetAndEscapesLabels(t *testing.T) {
	host := "mail"
	name := "mail\"\\\nnode"
	r := Report{Profile: catalog.Pragmatic, GeneratedAt: time.Unix(10, 0), Targets: []Target{{
		ID: "smtp://mail:25", Tool: catalog.ToolSMTPSTARTTLS, Host: &host, Name: name, Verdict: catalog.Fail,
		Findings: []Finding{{Check: catalog.CheckSTARTTLSOffered, Reason: catalog.ReasonSTARTTLSOfferedNo, Outcome: catalog.Fail, Anchor: catalog.AnchorAdvisory2}},
	}}}
	r.Recount()
	var out strings.Builder
	if err := r.Prom(&out); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	if strings.Count(text, string(metricTargetVerdict)+"{") != 4 {
		t.Fatalf("want four verdict series:\n%s", text)
	}
	if !strings.Contains(text, `name="mail\"\\\nnode"`) {
		t.Fatalf("target name label not escaped:\n%s", text)
	}
	if strings.Count(text, string(metricTargetVerdict)+"{target=") != 4 || !strings.Contains(text, "# TYPE "+string(metricTargetVerdict)+" "+string(metricTypeGauge)+"\n") {
		t.Fatalf("missing TYPE or verdict rows:\n%s", text)
	}
}

func TestPromUsesStrictUniqueDeterministicSeriesWithTypesBeforeData(t *testing.T) {
	r := Report{Profile: catalog.Pragmatic, GeneratedAt: time.Unix(20, 0), Targets: []Target{{
		ID: "ssh://host:22", Tool: catalog.ToolSSH, Name: "ssh-server", Verdict: catalog.Fail,
		Findings: []Finding{
			{Check: catalog.CheckSSHKEX, Reason: catalog.ReasonSSHKEXNoPQKEXOffered, Outcome: catalog.Fail, Anchor: catalog.AnchorAdvisory2},
			{Check: catalog.CheckSSHKEX, Reason: catalog.ReasonSSHKEXNoPQKEXOffered, Outcome: catalog.Fail, Anchor: catalog.AnchorAdvisory2},
		},
		Errors: []Error{{Stage: codes.StageSSH, Code: codes.CodeProtocol, Message: "probe failed"}},
	}}}
	r.Recount()
	var first, second strings.Builder
	if err := r.Prom(&first); err != nil {
		t.Fatal(err)
	}
	if err := r.Prom(&second); err != nil {
		t.Fatal(err)
	}
	if first.String() != second.String() {
		t.Fatal("Prometheus output is not deterministic")
	}
	labelPattern := `[a-zA-Z_][a-zA-Z0-9_]*="(?:[^"\\]|\\.)*"`
	linePattern := regexp.MustCompile(`^[a-zA-Z_:][a-zA-Z0-9_:]*(?:\{` + labelPattern + `(?:,` + labelPattern + `)*\})? -?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?$`)
	types := map[string]bool{}
	helps := map[string]bool{}
	series := map[string]bool{}
	activeVerdicts := 0
	for _, line := range strings.Split(strings.TrimSpace(first.String()), "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			fields := strings.Fields(line)
			if len(fields) != 4 || fields[3] != string(metricTypeGauge) {
				t.Fatalf("invalid TYPE line %q", line)
			}
			types[fields[2]] = true
			continue
		}
		if strings.HasPrefix(line, "# HELP ") {
			fields := strings.SplitN(line, " ", 4)
			if len(fields) != 4 || helps[fields[2]] || types[fields[2]] {
				t.Fatalf("invalid or late HELP line %q", line)
			}
			helps[fields[2]] = true
			continue
		}
		if !linePattern.MatchString(line) {
			t.Fatalf("invalid exposition line %q", line)
		}
		space := strings.IndexByte(line, ' ')
		nameAndLabels := line[:space]
		name := nameAndLabels
		if brace := strings.IndexByte(nameAndLabels, '{'); brace >= 0 {
			name = nameAndLabels[:brace]
		}
		if !types[name] {
			t.Fatalf("series precedes TYPE for %s", name)
		}
		if series[nameAndLabels] {
			t.Fatalf("duplicate series %q", nameAndLabels)
		}
		series[nameAndLabels] = true
		if strings.HasPrefix(line, string(metricTargetVerdict)+"{") && strings.HasSuffix(line, " 1") {
			activeVerdicts++
		}
	}
	if activeVerdicts != len(r.Targets) {
		t.Fatalf("active verdict series = %d, want %d", activeVerdicts, len(r.Targets))
	}
	for _, spec := range metricSpecs {
		if !helps[string(spec.name)] || !types[string(spec.name)] {
			t.Errorf("metric %s lacks HELP or TYPE", spec.name)
		}
	}
	for _, fragment := range []string{
		string(metricFinding) + `{target="ssh://host:22",tool="ssh",host="",name="ssh-server",check="ssh.kex"`,
		string(metricTargetErrors) + `{target="ssh://host:22",tool="ssh",host="",name="ssh-server"} 1`,
	} {
		if !strings.Contains(first.String(), fragment) {
			t.Errorf("missing Prometheus contract fragment %q", fragment)
		}
	}
}

func TestPromRejectsDuplicateTargetSeries(t *testing.T) {
	target := Target{ID: "tls://host:443", Tool: catalog.ToolTLS}
	r := Report{Targets: []Target{target, target}}
	var out strings.Builder
	if err := r.Prom(&out); err == nil || out.Len() != 0 {
		t.Fatalf("duplicate targets: output=%q error=%v", out.String(), err)
	}
}

func TestPromAndMarkdownKeepSameIDTargetsWithDifferentNames(t *testing.T) {
	host := "mail"
	r := Report{Targets: []Target{
		{ID: "tls://192.0.2.10:443", Tool: catalog.ToolTLS, Host: &host, Name: "alpha.example", Verdict: catalog.Pass,
			Findings: []Finding{{Check: catalog.CheckTLSGroups, Reason: catalog.ReasonTLSGroupsDefaultHybrid, Outcome: catalog.Pass, Anchor: catalog.AnchorValsorda}},
			Errors:   []Error{{Stage: codes.StageBaseline, Code: codes.CodeTimeout, Message: "baseline timeout"}}},
		{ID: "tls://192.0.2.10:443", Tool: catalog.ToolTLS, Host: &host, Name: "beta.example", Verdict: catalog.Fail,
			Findings: []Finding{{Check: catalog.CheckTLSGroups, Reason: catalog.ReasonTLSGroupsClassicalAcceptedAlone, Outcome: catalog.Fail, Anchor: catalog.AnchorAdvisory2}},
			Errors:   []Error{{Stage: codes.StageBaseline, Code: codes.CodeProtocol, Message: "baseline protocol error"}}},
	}}
	r.Recount()
	var prom, markdown strings.Builder
	if err := r.Prom(&prom); err != nil {
		t.Fatal(err)
	}
	if err := r.Markdown(&markdown); err != nil {
		t.Fatal(err)
	}
	if strings.Count(prom.String(), string(metricTargetVerdict)+`{target="tls://192.0.2.10:443"`) != 8 {
		t.Fatalf("verdict series lost SNI targets:\n%s", prom.String())
	}
	if !strings.Contains(prom.String(), `name="alpha.example"`) || !strings.Contains(prom.String(), `name="beta.example"`) {
		t.Fatalf("SNI names missing from Prometheus output:\n%s", prom.String())
	}
	for _, name := range []string{"alpha.example", "beta.example"} {
		if !strings.Contains(prom.String(), string(metricFinding)+`{target="tls://192.0.2.10:443",tool="tls",host="mail",name="`+name+`"`) || !strings.Contains(prom.String(), string(metricTargetErrors)+`{target="tls://192.0.2.10:443",tool="tls",host="mail",name="`+name+`"} 1`) {
			t.Errorf("per-target finding or error series missing name %q:\n%s", name, prom.String())
		}
	}
	if strings.Count(markdown.String(), `| tls&#58;//192.0.2.10:443 | mail |`) != 2 || !strings.Contains(markdown.String(), "alpha.example") || !strings.Contains(markdown.String(), "beta.example") {
		t.Fatalf("Markdown lost same-ID targets:\n%s", markdown.String())
	}
}

func TestPromUncheckedAggregatesByInventoryHostname(t *testing.T) {
	coverage := Report{
		Inventory: &Inventory{Hostname: "local.example"},
		Unchecked: []Unchecked{
			{Kind: UncheckedKindSocket, Subject: "127.0.0.1:1", Reason: UncheckedNoTool},
			{Kind: UncheckedKindSocket, Subject: "127.0.0.1:2", Reason: UncheckedNoTool},
		},
	}
	var out strings.Builder
	if err := coverage.Prom(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), string(metricUnchecked)+`{host="local.example",kind="socket",reason="no_tool"} 2`) {
		t.Fatalf("unchecked not aggregated by inventory hostname:\n%s", out.String())
	}
	coverage.Inventory = nil
	out.Reset()
	if err := coverage.Prom(&out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), string(metricUnchecked)+`{host="",kind="socket",reason="no_tool"} 2`) {
		t.Fatalf("missing inventory hostname was not empty/aggregated:\n%s", out.String())
	}
}

func TestMarkdownEscapesHostileFindingText(t *testing.T) {
	host := "mail|<tag>"
	banner := "SSH-2.0-OpenSSH_10.6|`<tag>[a]*_\x1b[31m"
	r := Report{GeneratedAt: time.Unix(10, 0), Targets: []Target{{
		ID: "ssh://host:22", Tool: catalog.ToolSSH, Name: "ssh-server", Host: &host, Verdict: catalog.Fail,
		Findings:     []Finding{{Check: catalog.CheckSSHVersion, Reason: catalog.ReasonSSHVersionNotOpenSSHOrHidden, Outcome: catalog.Fail, Title: "banner `x|<tag>[a]*_`", Observed: map[string]any{string(catalog.EvidenceBanner): banner}}},
		Observations: Observations{SSH: map[string]any{string(catalog.EvidenceBanner): banner}},
	}}}
	var out strings.Builder
	if err := r.Markdown(&out); err != nil {
		t.Fatal(err)
	}
	for _, escaped := range []string{`\|`, `\` + "`", "&lt;", `\[`, `\]`, `\*`, `\_`} {
		if !strings.Contains(out.String(), escaped) {
			t.Errorf("missing escaped token %q in:\n%s", escaped, out.String())
		}
	}
	if !strings.Contains(out.String(), `| mail\|&lt;tag&gt; |`) {
		t.Fatalf("host column missing or unsafe:\n%s", out.String())
	}
	if strings.ContainsRune(out.String(), '\x1b') || !strings.Contains(out.String(), `SSH-2.0-OpenSSH`) {
		t.Fatalf("hostile SSH banner was not rendered safely:\n%s", out.String())
	}
	data, err := json.Marshal(r.Targets)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"host":"mail|\u003ctag\u003e"`) {
		t.Fatalf("host missing from JSON: %s", data)
	}
}

func TestMarkdownEscapesBareURLAutolinksTildeAndAmpersand(t *testing.T) {
	r := Report{GeneratedAt: time.Unix(10, 0), Targets: []Target{{ID: "https://example.org/~path?x=1&y=2", Name: "www.example.org", Verdict: catalog.Pass}}}
	var out strings.Builder
	if err := r.Markdown(&out); err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"https&#58;//example.org/\\~path?x=1&amp;y=2", "www&#46;example.org"} {
		if !strings.Contains(out.String(), token) {
			t.Errorf("missing escaped token %q in:\n%s", token, out.String())
		}
	}
}

func TestTextRendersHostInventoryUncheckedAndCoverageSections(t *testing.T) {
	host := "mail"
	hint := "mail service"
	coverage := NewCoverage()
	coverage.SourcesExamined = []catalog.CoverageSource{catalog.SourceSniffTCP}
	coverage.SourcesSkipped = []CoverageSkipped{{Source: catalog.SourceProcessMap, Reason: catalog.CoverageDisabledByFlag}}
	coverage.Notes = []string{"inventory is partial"}
	r := Report{
		Targets:   []Target{{ID: "smtp://mail.example:25", Tool: catalog.ToolSMTPSTARTTLS, Address: "mail.example:25", Name: "mail.example", Host: &host, Verdict: catalog.Pass}},
		Inventory: &Inventory{Hostname: "mail.example", Sockets: []Socket{{Proto: SocketTCP, Bind: "127.0.0.1", Port: 25, Scope: ScopeLoopback, Identified: IdentifiedSMTP, Hint: &hint}}},
		Unchecked: []Unchecked{{Kind: UncheckedKindSocket, Subject: "mail.example:143", Reason: UncheckedNoTool, Detail: "not checked"}},
		Coverage:  &coverage,
	}
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"host=mail", "Inventory", "socket: tcp 127.0.0.1:25", "Not checked (1)", "Coverage", "inventory is partial"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q from text report:\n%s", want, out.String())
		}
	}
}
