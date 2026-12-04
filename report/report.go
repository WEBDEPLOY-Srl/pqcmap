// SPDX-License-Identifier: Apache-2.0
package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"reflect"
	"sort"
	"strings"
	"time"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/sanitize"
)

// BoundObserved caps each finding's serialized evidence at 4 KiB.
func BoundObserved(observed map[string]any) map[string]any {
	data, err := json.Marshal(observed)
	if err != nil {
		return map[string]any{"truncated": true}
	}
	if len(data) <= 4096 {
		return observed
	}
	digest := sha256.Sum256(data)
	return map[string]any{"truncated": true, "sha256": fmt.Sprintf("%x", digest), "originalBytes": len(data)}
}

const SchemaVersion = "pqgrade-report/v1"

type Scanner struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	Commit         string `json:"commit"`
	CatalogVersion string `json:"catalogVersion"`
}
type Summary struct {
	Targets int `json:"targets"`
	Pass    int `json:"pass"`
	Warn    int `json:"warn"`
	Fail    int `json:"fail"`
	Error   int `json:"error"`
}
type Error struct {
	Stage   string `json:"stage"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
type Finding struct {
	Check    catalog.CheckID `json:"check"`
	Reason   catalog.Reason  `json:"reason"`
	Outcome  catalog.Outcome `json:"outcome"`
	Anchor   catalog.Anchor  `json:"anchor,omitempty"`
	Title    string          `json:"title"`
	Observed map[string]any  `json:"observed"`
	DocURL   string          `json:"docUrl"`
}
type Observations struct {
	TLS any `json:"tls"`
	SSH any `json:"ssh"`
}
type Target struct {
	ID           string          `json:"id"`
	Tool         catalog.ToolID  `json:"tool"`
	Address      string          `json:"address"`
	Name         string          `json:"name"`
	Host         *string         `json:"host"`
	Verdict      catalog.Outcome `json:"verdict"`
	Findings     []Finding       `json:"findings"`
	Observations Observations    `json:"observations"`
	Errors       []Error         `json:"errors"`
	DurationMS   int64           `json:"durationMs"`
}
type Report struct {
	SchemaVersion string          `json:"schemaVersion"`
	Scanner       Scanner         `json:"scanner"`
	Profile       catalog.Profile `json:"profile"`
	GeneratedAt   time.Time       `json:"generatedAt"`
	Targets       []Target        `json:"targets"`
	Summary       Summary         `json:"summary"`
}

func New(profile catalog.Profile, version, commit string) Report {
	return Report{SchemaVersion: SchemaVersion, Scanner: Scanner{Name: "pqgrade", Version: version, Commit: commit, CatalogVersion: catalog.CatalogVersion}, Profile: profile, GeneratedAt: time.Now().UTC(), Targets: []Target{}}
}
func (r *Report) Recount() {
	r.Summary = Summary{Targets: len(r.Targets)}
	for _, t := range r.Targets {
		switch t.Verdict {
		case catalog.Pass:
			r.Summary.Pass++
		case catalog.Warn:
			r.Summary.Warn++
		case catalog.Fail:
			r.Summary.Fail++
		case catalog.Error:
			r.Summary.Error++
		}
	}
}
func (r Report) JSON(w io.Writer) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(r)
}
func (r Report) Text(w io.Writer) error {
	showHint := false
	for _, t := range r.Targets {
		id := sanitize.Remote([]byte(t.ID), 1024)
		name := sanitize.Remote([]byte(t.Name), 256)
		if _, e := fmt.Fprintf(w, "%s  %s", id, strings.ToUpper(string(t.Verdict))); e != nil {
			return e
		}
		if name != "" && !strings.EqualFold(name, addressHost(t.Address)) {
			if _, e := fmt.Fprintf(w, "  %s", name); e != nil {
				return e
			}
		}
		if _, e := io.WriteString(w, "\n"); e != nil {
			return e
		}
		findings := append([]Finding(nil), t.Findings...)
		sort.Slice(findings, func(i, j int) bool {
			iRank, jRank := outcomeRank(findings[i].Outcome), outcomeRank(findings[j].Outcome)
			if iRank != jRank {
				return iRank < jRank
			}
			return findings[i].Reason < findings[j].Reason
		})
		for _, f := range findings {
			if f.Outcome == catalog.Warn || f.Outcome == catalog.Fail {
				showHint = true
			}
			detail := f.Title
			if evidence := observedText(f.Observed); evidence != "" {
				detail += "; " + evidence
			}
			if note := profileNote(r.Profile, f); note != "" {
				detail += " (" + note + ")"
			}
			if _, e := fmt.Fprintf(w, "  %-5s %-48s %s\n", f.Outcome, f.Reason, detail); e != nil {
				return e
			}
		}
		for _, e := range t.Errors {
			if _, err := fmt.Fprintf(w, "  error %-16s %s\n", sanitize.Remote([]byte(e.Code), 64), sanitize.Remote([]byte(e.Message), 256)); err != nil {
				return err
			}
		}
	}
	if showHint {
		if _, err := io.WriteString(w, "Run \"pqgrade explain <reason>\" for what it means and how to fix it.\n"); err != nil {
			return err
		}
	}
	targetLabel := "targets"
	if r.Summary.Targets == 1 {
		targetLabel = "target"
	}
	_, err := fmt.Fprintf(w, "Summary: %d %s, %d pass, %d warn, %d fail, %d error\n", r.Summary.Targets, targetLabel, r.Summary.Pass, r.Summary.Warn, r.Summary.Fail, r.Summary.Error)
	return err
}

func addressHost(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}

func outcomeRank(outcome catalog.Outcome) int {
	switch outcome {
	case catalog.Fail:
		return 0
	case catalog.Warn:
		return 1
	case catalog.Error:
		return 2
	case catalog.Pass:
		return 3
	case catalog.Info:
		return 4
	case catalog.Skipped:
		return 5
	default:
		return 6
	}
}

func profileNote(profile catalog.Profile, finding Finding) string {
	_, spec, ok := catalog.ReasonByCode(string(finding.Reason))
	if !ok || spec.Outcomes[catalog.Pragmatic] == spec.Outcomes[catalog.CNSA] {
		return ""
	}
	note, anchor := spec.Notes[profile], spec.Anchors[profile]
	if note == "" || anchor == "" {
		return ""
	}
	return string(anchor) + ": " + sanitize.Remote([]byte(note), 256)
}

func observedText(observed map[string]any) string {
	if len(observed) == 0 {
		return ""
	}
	labels := map[string]string{
		"selectedGroup": "selected", "classicalAcceptedAlone": "accepted alone",
		"rejectedAlone": "rejected alone", "hybridsAcceptedAlone": "hybrids accepted alone",
		"keyAlgorithm": "leaf", "signatureAlgorithm": "signature", "kexOffered": "offered",
		"hostKeysOffered": "offered", "tls12": "TLS 1.2", "baselineVersion": "baseline",
		"chainKeyAlgorithms": "chain keys", "errorCode": "probe error", "inconclusive": "inconclusive",
	}
	keys := make([]string, 0, len(observed))
	for key := range observed {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		value, ok := renderObservedValue(observed[key])
		if !ok {
			continue
		}
		label := labels[key]
		if label == "" {
			label = key
		}
		parts = append(parts, label+": "+value)
	}
	return strings.Join(parts, "; ")
}

func renderObservedValue(value any) (string, bool) {
	switch value := value.(type) {
	case string:
		return sanitize.Remote([]byte(value), 512), true
	case []string:
		return renderObservedList(value), true
	case []any:
		items := make([]string, 0, len(value))
		for _, item := range value {
			if text, ok := renderObservedValue(item); ok {
				items = append(items, text)
			}
		}
		return renderObservedList(items), true
	case nil:
		return "null", true
	case bool, int, int32, int64, uint, uint32, uint64, float32, float64:
		return fmt.Sprint(value), true
	default:
		reflected := reflect.ValueOf(value)
		if reflected.IsValid() && (reflected.Kind() == reflect.Slice || reflected.Kind() == reflect.Array) {
			const maxShown = 4
			count := reflected.Len()
			items := make([]string, 0, min(count, maxShown)+1)
			for i := 0; i < count && i < maxShown; i++ {
				item, ok := renderObservedValue(reflected.Index(i).Interface())
				if ok {
					items = append(items, sanitize.Remote([]byte(item), 256))
				}
			}
			if count > maxShown {
				items = append(items, fmt.Sprintf("+%d more", count-maxShown))
			}
			return strings.Join(items, ", "), true
		}
		data, err := json.Marshal(value)
		if err != nil {
			return "", false
		}
		return sanitize.Remote(data, 512), true
	}
}

func renderObservedList(values []string) string {
	const maxShown = 4
	count := len(values)
	values = append([]string(nil), values...)
	if count > maxShown {
		values = values[:maxShown]
	}
	for i, value := range values {
		values[i] = sanitize.Remote([]byte(value), 256)
	}
	if count > maxShown {
		values = append(values, fmt.Sprintf("+%d more", count-maxShown))
	}
	return strings.Join(values, ", ")
}
