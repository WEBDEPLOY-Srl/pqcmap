// SPDX-License-Identifier: Apache-2.0
package catalog

import "testing"

func TestCheckWithReplacesReasonIncludingNotesWithoutMutation(t *testing.T) {
	original, _ := CheckByID(CheckTLSVersions)
	replacement := ReasonSpec{
		Code: ReasonTLSVersionsTls12Accepted, Summary: "SMTP TLS 1.2",
		Outcomes: map[Profile]Outcome{Pragmatic: Info, CNSA: Info},
		Anchors:  map[Profile]Anchor{Pragmatic: AnchorAdvisory2, CNSA: AnchorAdvisory2},
		Notes:    map[Profile]string{Pragmatic: "SMTP policy", CNSA: "SMTP policy"},
	}
	updated := original.With(replacement)
	if len(updated.Reasons) != len(original.Reasons) {
		t.Fatalf("reason count changed: %d", len(updated.Reasons))
	}
	for _, reason := range updated.Reasons {
		if reason.Code == replacement.Code {
			if reason.Summary != replacement.Summary || reason.Outcomes[Pragmatic] != Info || reason.Notes[Pragmatic] != "SMTP policy" {
				t.Fatalf("replacement incomplete: %+v", reason)
			}
		}
	}
	if original.Reasons[1].Outcomes[Pragmatic] != Warn || original.Reasons[1].Notes != nil {
		t.Fatalf("original mutated: %+v", original.Reasons[1])
	}
}
