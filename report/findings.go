// SPDX-License-Identifier: Apache-2.0

package report

import "github.com/WEBDEPLOY-Srl/pqcmap/catalog"

// AppendFindings converts catalog findings into report findings with the
// outcome, anchor and summary the target's tool assigns them under profile,
// appends them to the target and raises its verdict. docURL builds each
// finding's documentation link; nil leaves it empty.
func (t *Target) AppendFindings(findings []catalog.Finding, profile catalog.Profile, docURL func(catalog.CheckID, catalog.Reason) string) {
	for _, f := range findings {
		spec, ok := catalog.ReasonFor(t.Tool, f.Reason)
		if !ok {
			continue
		}
		doc := ""
		if docURL != nil {
			doc = docURL(f.Check, f.Reason)
		}
		finding := Finding{
			Check: f.Check, Reason: f.Reason, Outcome: spec.Outcomes[profile], Anchor: spec.Anchors[profile],
			Title: spec.Summary, Observed: BoundObserved(f.Observed), DocURL: doc,
		}
		t.Findings = append(t.Findings, finding)
		if OutcomeSeverity(finding.Outcome) > OutcomeSeverity(t.Verdict) {
			t.Verdict = finding.Outcome
		}
	}
}

// OutcomeSeverity orders outcomes for a target's verdict: fail > warn >
// error > pass; info and skipped do not raise it.
func OutcomeSeverity(o catalog.Outcome) int {
	switch o {
	case catalog.Fail:
		return 4
	case catalog.Warn:
		return 3
	case catalog.Error:
		return 2
	case catalog.Pass:
		return 1
	}
	return 0
}
