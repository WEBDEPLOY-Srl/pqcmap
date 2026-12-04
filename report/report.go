// SPDX-License-Identifier: Apache-2.0
package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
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
	for _, t := range r.Targets {
		if _, e := fmt.Fprintf(w, "%s  %s  %s\n", t.ID, strings.ToUpper(string(t.Verdict)), t.Name); e != nil {
			return e
		}
		findings := append([]Finding(nil), t.Findings...)
		sort.Slice(findings, func(i, j int) bool { return findings[i].Reason < findings[j].Reason })
		for _, f := range findings {
			if _, e := fmt.Fprintf(w, "  %-5s %-48s %s\n", f.Outcome, f.Reason, f.Title); e != nil {
				return e
			}
		}
		for _, e := range t.Errors {
			if _, err := fmt.Fprintf(w, "  error %-16s %s\n", e.Code, e.Message); err != nil {
				return err
			}
		}
	}
	_, err := fmt.Fprintf(w, "Summary: %d targets, %d pass, %d warn, %d fail, %d error\n", r.Summary.Targets, r.Summary.Pass, r.Summary.Warn, r.Summary.Fail, r.Summary.Error)
	return err
}
