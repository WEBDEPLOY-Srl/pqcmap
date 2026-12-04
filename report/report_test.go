// SPDX-License-Identifier: Apache-2.0
package report

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestBoundObserved(t *testing.T) {
	small := map[string]any{"group": "X25519"}
	if got := BoundObserved(small); got["group"] != "X25519" {
		t.Fatalf("small observation changed: %v", got)
	}
	large := BoundObserved(map[string]any{"remote": strings.Repeat("x", 5000)})
	data, e := json.Marshal(large)
	if e != nil {
		t.Fatal(e)
	}
	if len(data) > 4096 {
		t.Fatalf("bounded observation has %d bytes", len(data))
	}
	if large["truncated"] != true {
		t.Fatalf("large observation not marked: %v", large)
	}
}

func TestTextDoesNotReorderReportFindings(t *testing.T) {
	r := Report{Targets: []Target{{ID: "ssh://example.org:22", Name: "example.org", Verdict: "warn", Findings: []Finding{{Reason: "z.last", Title: "last"}, {Reason: "a.first", Title: "first"}}}}}
	var out strings.Builder
	if err := r.Text(&out); err != nil {
		t.Fatal(err)
	}
	if r.Targets[0].Findings[0].Reason != "z.last" || r.Targets[0].Findings[1].Reason != "a.first" {
		t.Fatalf("Text mutated report order: %+v", r.Targets[0].Findings)
	}
}
