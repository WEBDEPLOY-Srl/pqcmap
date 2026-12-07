// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
)

type Format string

const (
	FormatText       Format = "text"
	FormatJSON       Format = "json"
	FormatMarkdown   Format = "markdown"
	FormatPrometheus Format = "prom"
	FormatCBOM       Format = "cbom"
)

func Formats() []Format {
	return []Format{FormatText, FormatJSON, FormatMarkdown, FormatPrometheus, FormatCBOM}
}
func RenderFormats() []Format {
	return []Format{FormatText, FormatMarkdown, FormatPrometheus, FormatCBOM}
}

func ParseFormat(raw string) (Format, error) {
	value := Format(raw)
	switch value {
	case FormatText, FormatJSON, FormatMarkdown, FormatPrometheus, FormatCBOM:
		return value, nil
	default:
		return "", fmt.Errorf("unknown output format %q", raw)
	}
}

type metricName string
type labelName string
type metricType string

const (
	metricInfo          metricName = metricName(ScannerPQCMap + "_info")
	metricScanTimestamp metricName = metricName(ScannerPQCMap + "_scan_timestamp_seconds")
	metricScanDuration  metricName = metricName(ScannerPQCMap + "_scan_duration_seconds")
	metricTargets       metricName = metricName(ScannerPQCMap + "_targets")
	metricTargetVerdict metricName = metricName(ScannerPQCMap + "_target_verdict")
	metricFinding       metricName = metricName(ScannerPQCMap + "_finding")
	metricTargetErrors  metricName = metricName(ScannerPQCMap + "_target_errors")
	metricUnchecked     metricName = metricName(ScannerPQCMap + "_unchecked")
)

const metricTypeGauge metricType = "gauge"

const (
	labelVersion        labelName = "version"
	labelCommit         labelName = "commit"
	labelCatalogVersion labelName = "catalogVersion"
	labelProfile        labelName = "profile"
	labelMode           labelName = "mode"
	labelVerdict        labelName = "verdict"
	labelTarget         labelName = "target"
	labelTool           labelName = "tool"
	labelHost           labelName = "host"
	labelTargetName     labelName = "name"
	labelCheck          labelName = "check"
	labelReason         labelName = "reason"
	labelOutcome        labelName = "outcome"
	labelAnchor         labelName = "anchor"
	labelKind           labelName = "kind"
)

type metricSpec struct {
	name metricName
	help string
}

var metricSpecs = []metricSpec{
	{name: metricInfo, help: "Scanner build and run information."},
	{name: metricScanTimestamp, help: "Report generation time in Unix seconds."},
	{name: metricScanDuration, help: "Sum of target probe durations in seconds."},
	{name: metricTargets, help: "Target count by verdict."},
	{name: metricTargetVerdict, help: "One active verdict per target identity."},
	{name: metricFinding, help: "Reported finding per target."},
	{name: metricTargetErrors, help: "Error count per target."},
	{name: metricUnchecked, help: "Unchecked item count by host, kind, and reason."},
}

func (r Report) Prom(w io.Writer) error {
	seenTargets := make(map[targetSeriesKey]bool, len(r.Targets))
	for _, target := range r.Targets {
		key := targetSeriesKey{id: target.ID, name: target.Name}
		if seenTargets[key] {
			return fmt.Errorf("duplicate Prometheus target series for (%q,%q)", target.ID, target.Name)
		}
		seenTargets[key] = true
	}
	for _, spec := range metricSpecs {
		if spec.help != "" {
			if _, err := fmt.Fprintf(w, "# HELP %s %s\n", spec.name, spec.help); err != nil {
				return err
			}
		}
		if _, err := fmt.Fprintf(w, "# TYPE %s %s\n", spec.name, metricTypeGauge); err != nil {
			return err
		}
		switch spec.name {
		case metricInfo:
			if err := writeMetric(w, spec.name, []labelValue{{labelVersion, r.Scanner.Version}, {labelCommit, r.Scanner.Commit}, {labelCatalogVersion, r.Scanner.CatalogVersion}, {labelProfile, string(r.Profile)}, {labelMode, string(r.Mode)}}, 1); err != nil {
				return err
			}
		case metricScanTimestamp:
			if err := writeMetric(w, spec.name, nil, float64(r.GeneratedAt.Unix())); err != nil {
				return err
			}
		case metricScanDuration:
			var elapsed time.Duration
			for _, target := range r.Targets {
				elapsed += time.Duration(target.DurationMS) * time.Millisecond
			}
			if err := writeMetric(w, spec.name, nil, elapsed.Seconds()); err != nil {
				return err
			}
		case metricTargets:
			for _, row := range []struct {
				outcome catalog.Outcome
				count   int
			}{
				{catalog.Pass, r.Summary.Pass}, {catalog.Warn, r.Summary.Warn}, {catalog.Fail, r.Summary.Fail}, {catalog.Error, r.Summary.Error},
			} {
				if err := writeMetric(w, spec.name, []labelValue{{labelVerdict, string(row.outcome)}}, float64(row.count)); err != nil {
					return err
				}
			}
		case metricTargetVerdict:
			for _, target := range sortedTargets(r.Targets) {
				for _, verdict := range []catalog.Outcome{catalog.Pass, catalog.Warn, catalog.Fail, catalog.Error} {
					value := float64(0)
					if target.Verdict == verdict {
						value = 1
					}
					if err := writeMetric(w, spec.name, targetVerdictLabels(target, verdict), value); err != nil {
						return err
					}
				}
			}
		case metricFinding:
			for _, target := range sortedTargets(r.Targets) {
				findings := append([]Finding(nil), target.Findings...)
				sort.SliceStable(findings, func(i, j int) bool {
					if findings[i].Check != findings[j].Check {
						return findings[i].Check < findings[j].Check
					}
					if findings[i].Reason != findings[j].Reason {
						return findings[i].Reason < findings[j].Reason
					}
					if findings[i].Outcome != findings[j].Outcome {
						return findings[i].Outcome < findings[j].Outcome
					}
					return findings[i].Anchor < findings[j].Anchor
				})
				seen := map[findingSeries]bool{}
				for _, finding := range findings {
					series := findingSeries{check: finding.Check, reason: finding.Reason, outcome: finding.Outcome, anchor: finding.Anchor}
					if seen[series] {
						continue
					}
					seen[series] = true
					labels := baseTargetLabels(target)
					labels = append(labels, labelValue{labelCheck, string(finding.Check)}, labelValue{labelReason, string(finding.Reason)}, labelValue{labelOutcome, string(finding.Outcome)}, labelValue{labelAnchor, string(finding.Anchor)})
					if err := writeMetric(w, spec.name, labels, 1); err != nil {
						return err
					}
				}
			}
		case metricTargetErrors:
			for _, target := range sortedTargets(r.Targets) {
				if err := writeMetric(w, spec.name, baseTargetLabels(target), float64(len(target.Errors))); err != nil {
					return err
				}
			}
		case metricUnchecked:
			counts := map[uncheckedSeries]int{}
			host := ""
			if r.Inventory != nil {
				host = r.Inventory.Hostname
			}
			if r.Unchecked != nil {
				for _, row := range r.Unchecked {
					counts[uncheckedSeries{host: host, kind: row.Kind, reason: row.Reason}]++
				}
			}
			series := make([]uncheckedSeries, 0, len(counts))
			for row := range counts {
				series = append(series, row)
			}
			sort.Slice(series, func(i, j int) bool {
				if series[i].host != series[j].host {
					return series[i].host < series[j].host
				}
				if series[i].kind != series[j].kind {
					return series[i].kind < series[j].kind
				}
				return series[i].reason < series[j].reason
			})
			for _, row := range series {
				labels := []labelValue{{labelHost, row.host}, {labelKind, string(row.kind)}, {labelReason, string(row.reason)}}
				if err := writeMetric(w, spec.name, labels, float64(counts[row])); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

type uncheckedSeries struct {
	host   string
	kind   UncheckedKind
	reason UncheckedReason
}

type targetSeriesKey struct{ id, name string }

type findingSeries struct {
	check   catalog.CheckID
	reason  catalog.Reason
	outcome catalog.Outcome
	anchor  catalog.Anchor
}

type labelValue struct {
	name  labelName
	value string
}

func baseTargetLabels(target Target) []labelValue {
	host := ""
	if target.Host != nil {
		host = *target.Host
	}
	return []labelValue{{labelTarget, target.ID}, {labelTool, string(target.Tool)}, {labelHost, host}, {labelTargetName, target.Name}}
}

func targetVerdictLabels(target Target, verdict catalog.Outcome) []labelValue {
	labels := baseTargetLabels(target)
	labels = append(labels, labelValue{labelVerdict, string(verdict)})
	return labels
}

func writeMetric(w io.Writer, name metricName, labels []labelValue, value float64) error {
	if _, err := io.WriteString(w, string(name)); err != nil {
		return err
	}
	if len(labels) > 0 {
		if _, err := io.WriteString(w, "{"); err != nil {
			return err
		}
		for i, label := range labels {
			if i > 0 {
				if _, err := io.WriteString(w, ","); err != nil {
					return err
				}
			}
			if _, err := fmt.Fprintf(w, "%s=\"%s\"", label.name, prometheusEscape(label.value)); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(w, "}"); err != nil {
			return err
		}
	}
	_, err := fmt.Fprintf(w, " %g\n", value)
	return err
}

func sortedTargets(targets []Target) []Target {
	out := append([]Target(nil), targets...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return targetHost(out[i]) < targetHost(out[j])
	})
	return out
}

func targetHost(target Target) string {
	if target.Host == nil {
		return ""
	}
	return *target.Host
}

func prometheusEscape(value string) string {
	value = strings.ToValidUTF8(value, "�")
	var escaped strings.Builder
	for _, r := range value {
		switch r {
		case '\\':
			escaped.WriteString(`\\`)
		case '"':
			escaped.WriteString(`\"`)
		case '\n':
			escaped.WriteString(`\n`)
		case '\r':
			escaped.WriteString(`\n`)
		default:
			if unicode.IsControl(r) {
				escaped.WriteString(sanitize.Remote([]byte(string(r)), 16))
			} else if utf8.ValidRune(r) {
				escaped.WriteRune(r)
			}
		}
	}
	return escaped.String()
}

func (r Report) Markdown(w io.Writer) error {
	scanner := r.Scanner.Name
	if scanner == "" {
		scanner = ScannerPQCMap
	}
	if _, err := fmt.Fprintf(w, "# %s report\n\nProfile: **%s**\n\nGenerated: %s\n\n", markdownEscape(string(scanner)), markdownEscape(string(r.Profile)), r.GeneratedAt.UTC().Format(time.RFC3339)); err != nil {
		return err
	}
	if _, err := io.WriteString(w, "## Targets\n\n| Target | Host | Name | Tool | Verdict | Findings |\n|---|---|---|---|---|---|\n"); err != nil {
		return err
	}
	for _, target := range sortedTargets(r.Targets) {
		host := ""
		if target.Host != nil {
			host = *target.Host
		}
		if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s | %s | %d |\n", markdownEscape(target.ID), markdownEscape(host), markdownEscape(target.Name), markdownEscape(string(target.Tool)), markdownEscape(string(target.Verdict)), len(target.Findings)); err != nil {
			return err
		}
	}
	if _, err := io.WriteString(w, "\n## Findings\n\n| Target | Check | Reason | Outcome | Guidance |\n|---|---|---|---|---|\n"); err != nil {
		return err
	}
	for _, target := range sortedTargets(r.Targets) {
		findings := append([]Finding(nil), target.Findings...)
		sort.SliceStable(findings, func(i, j int) bool {
			if findings[i].Check != findings[j].Check {
				return findings[i].Check < findings[j].Check
			}
			if findings[i].Reason != findings[j].Reason {
				return findings[i].Reason < findings[j].Reason
			}
			if findings[i].Outcome != findings[j].Outcome {
				return findings[i].Outcome < findings[j].Outcome
			}
			if findings[i].Anchor != findings[j].Anchor {
				return findings[i].Anchor < findings[j].Anchor
			}
			return findings[i].Title < findings[j].Title
		})
		for _, finding := range findings {
			guidance := finding.Title
			if detail := observedText(finding.Reason, finding.Title, finding.Observed, target.Observations); detail != "" {
				guidance += "; " + detail
			}
			if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s | %s |\n", markdownEscape(target.ID), markdownEscape(string(finding.Check)), markdownEscape(string(finding.Reason)), markdownEscape(string(finding.Outcome)), markdownEscape(guidance)); err != nil {
				return err
			}
		}
	}
	if hasTargetErrors(r.Targets) {
		if _, err := io.WriteString(w, "\n## Errors\n\n| Target | Stage | Code | Message |\n|---|---|---|---|\n"); err != nil {
			return err
		}
		for _, target := range sortedTargets(r.Targets) {
			for _, targetErr := range target.Errors {
				if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s |\n", markdownEscape(target.ID), markdownEscape(string(targetErr.Stage)), markdownEscape(string(targetErr.Code)), markdownEscape(targetErr.Message)); err != nil {
					return err
				}
			}
		}
	}
	if r.Inventory != nil {
		if _, err := io.WriteString(w, "\n## Inventory\n\n"); err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "Hostname: %s  \nPlatform: %s\n\n", markdownEscape(r.Inventory.Hostname), markdownEscape(r.Inventory.Platform)); err != nil {
			return err
		}
		if len(r.Inventory.Names.Sources) > 0 || r.Inventory.Names.Count > 0 {
			names := make([]string, 0, len(r.Inventory.Names.Sources))
			for _, source := range r.Inventory.Names.Sources {
				names = append(names, string(source))
			}
			sort.Strings(names)
			if _, err := fmt.Fprintf(w, "Names: %d from %s\n\n", r.Inventory.Names.Count, markdownEscape(strings.Join(names, ", "))); err != nil {
				return err
			}
		}
		if len(r.Inventory.Sockets) > 0 {
			if _, err := io.WriteString(w, "| Bind | Protocol | Port | Scope | UID | Process | NetNS | Identified | Hint | Targets |\n|---|---|---:|---|---:|---|---|---|---|---|\n"); err != nil {
				return err
			}
			for _, socket := range r.Inventory.Sockets {
				hint := ""
				if socket.Hint != nil {
					hint = *socket.Hint
				}
				process := ""
				if socket.Process != nil {
					process = *socket.Process
				}
				if _, err := fmt.Fprintf(w, "| %s | %s | %d | %s | %d | %s | %s | %s | %s | %s |\n", markdownEscape(socket.Bind), markdownEscape(string(socket.Proto)), socket.Port, markdownEscape(string(socket.Scope)), socket.UID, markdownEscape(process), markdownEscape(socket.NetNS), markdownEscape(string(socket.Identified)), markdownEscape(hint), markdownEscape(strings.Join(socket.Targets, ", "))); err != nil {
					return err
				}
			}
			if _, err := io.WriteString(w, "\n"); err != nil {
				return err
			}
		}
		if len(r.Inventory.Files) > 0 {
			if _, err := io.WriteString(w, "| File | Tool | Readable | Resolved |\n|---|---|---|---|\n"); err != nil {
				return err
			}
			for _, file := range r.Inventory.Files {
				if _, err := fmt.Fprintf(w, "| %s | %s | %t | %s |\n", markdownEscape(file.Path), markdownEscape(string(file.Tool)), file.Readable, markdownEscape(file.Resolved)); err != nil {
					return err
				}
			}
			if _, err := io.WriteString(w, "\n"); err != nil {
				return err
			}
		}
		if len(r.Inventory.Software) > 0 {
			if _, err := io.WriteString(w, "| Package | Version | Source | Hint |\n|---|---|---|---|\n"); err != nil {
				return err
			}
			for _, software := range r.Inventory.Software {
				if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s |\n", markdownEscape(software.Package), markdownEscape(software.Version), markdownEscape(string(software.Source)), markdownEscape(software.Hint)); err != nil {
					return err
				}
			}
		}
	}
	if len(r.Unchecked) > 0 {
		if _, err := io.WriteString(w, "\n## Not checked\n\n| Subject | Kind | Reason | Detail |\n|---|---|---|---|\n"); err != nil {
			return err
		}
		rows := append([]Unchecked(nil), r.Unchecked...)
		sort.SliceStable(rows, func(i, j int) bool {
			if rows[i].Subject != rows[j].Subject {
				return rows[i].Subject < rows[j].Subject
			}
			if rows[i].Kind != rows[j].Kind {
				return rows[i].Kind < rows[j].Kind
			}
			if rows[i].Reason != rows[j].Reason {
				return rows[i].Reason < rows[j].Reason
			}
			return rows[i].Detail < rows[j].Detail
		})
		for _, row := range rows {
			if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s |\n", markdownEscape(row.Subject), markdownEscape(string(row.Kind)), markdownEscape(string(row.Reason)), markdownEscape(row.Detail)); err != nil {
				return err
			}
		}
	}
	if r.Coverage != nil {
		if _, err := io.WriteString(w, "\n## Coverage\n\n### Sources examined\n\n"); err != nil {
			return err
		}
		for _, source := range catalogCoverageSources(*r.Coverage) {
			if _, err := fmt.Fprintf(w, "- %s\n", markdownEscape(source)); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(w, "\n### Supported protocols\n\n"); err != nil {
			return err
		}
		supported := make([]string, 0, len(r.Coverage.ProtocolsSupported))
		for _, protocol := range r.Coverage.ProtocolsSupported {
			supported = append(supported, string(protocol))
		}
		sort.Strings(supported)
		for _, protocol := range supported {
			if _, err := fmt.Fprintf(w, "- %s\n", markdownEscape(protocol)); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(w, "\n### Sources skipped\n\n| Source | Reason |\n|---|---|\n"); err != nil {
			return err
		}
		for _, row := range r.Coverage.SourcesSkipped {
			if _, err := fmt.Fprintf(w, "| %s | %s |\n", markdownEscape(string(row.Source)), markdownEscape(string(row.Reason))); err != nil {
				return err
			}
		}
		if _, err := io.WriteString(w, "\n### Unsupported protocols\n\n| Protocol | Transport | Ports | Reason |\n|---|---|---|---|\n"); err != nil {
			return err
		}
		for _, row := range r.Coverage.ProtocolsNotSupported {
			if _, err := fmt.Fprintf(w, "| %s | %s | %s | %s |\n", markdownEscape(string(row.Protocol)), markdownEscape(string(row.Transport)), markdownEscape(joinInts(row.Ports)), markdownEscape(string(row.Reason))); err != nil {
				return err
			}
		}
		for _, note := range r.Coverage.Notes {
			if _, err := fmt.Fprintf(w, "\n- %s", markdownEscape(note)); err != nil {
				return err
			}
		}
		if len(r.Coverage.Notes) > 0 {
			if _, err := io.WriteString(w, "\n"); err != nil {
				return err
			}
		}
	}
	if _, err := fmt.Fprintf(w, "\n## Summary\n\n%d targets: %d pass, %d warn, %d fail, %d error\n", r.Summary.Targets, r.Summary.Pass, r.Summary.Warn, r.Summary.Fail, r.Summary.Error); err != nil {
		return err
	}
	return nil
}

func hasTargetErrors(targets []Target) bool {
	for _, target := range targets {
		if len(target.Errors) > 0 {
			return true
		}
	}
	return false
}

func markdownEscape(value string) string {
	value = sanitize.Remote([]byte(value), 8192)
	var escaped strings.Builder
	for i := 0; i < len(value); {
		if strings.HasPrefix(value[i:], "www.") {
			escaped.WriteString("www&#46;")
			i += len("www.")
			continue
		}
		if strings.HasPrefix(value[i:], "://") {
			escaped.WriteString("&#58;//")
			i += len("://")
			continue
		}
		character, size := utf8.DecodeRuneInString(value[i:])
		switch character {
		case '\\', '|', '`', '[', ']', '*', '_':
			escaped.WriteRune('\\')
			escaped.WriteRune(character)
		case '~':
			escaped.WriteString("\\~")
		case '&':
			escaped.WriteString("&amp;")
		case '@':
			escaped.WriteString("&#64;")
		case '<':
			escaped.WriteString("&lt;")
		case '>':
			escaped.WriteString("&gt;")
		default:
			escaped.WriteRune(character)
		}
		i += size
	}
	return escaped.String()
}

func catalogCoverageSources(coverage Coverage) []string {
	out := make([]string, 0, len(coverage.SourcesExamined))
	for _, source := range coverage.SourcesExamined {
		out = append(out, string(source))
	}
	sort.Strings(out)
	return out
}

func joinInts(values []int) string {
	parts := make([]string, 0, len(values))
	for _, value := range values {
		parts = append(parts, fmt.Sprint(value))
	}
	return strings.Join(parts, ", ")
}
