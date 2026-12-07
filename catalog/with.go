// SPDX-License-Identifier: Apache-2.0

package catalog

// With returns a copy of the check with matching reason rows replaced.
func (check Check) With(rows ...ReasonSpec) Check {
	updated := Check{ID: check.ID, Title: check.Title, Advisory: append([]int(nil), check.Advisory...), Reasons: make([]ReasonSpec, len(check.Reasons)), Run: check.Run}
	if updated.Run == nil {
		id := check.ID
		updated.Run = func(observations Observations) []Finding {
			base, ok := CheckByID(id)
			if !ok || base.Run == nil {
				return nil
			}
			return base.Run(observations)
		}
	}
	for i, reason := range check.Reasons {
		updated.Reasons[i] = cloneReasonSpec(reason)
	}
	for _, replacement := range rows {
		for i, reason := range updated.Reasons {
			if reason.Code == replacement.Code {
				updated.Reasons[i] = cloneReasonSpec(replacement)
				break
			}
		}
	}
	return updated
}

func cloneReasonSpec(reason ReasonSpec) ReasonSpec {
	copy := reason
	copy.Outcomes = make(map[Profile]Outcome, len(reason.Outcomes))
	for profile, outcome := range reason.Outcomes {
		copy.Outcomes[profile] = outcome
	}
	copy.Anchors = make(map[Profile]Anchor, len(reason.Anchors))
	for profile, anchor := range reason.Anchors {
		copy.Anchors[profile] = anchor
	}
	if reason.Notes != nil {
		copy.Notes = make(map[Profile]string, len(reason.Notes))
		for profile, note := range reason.Notes {
			copy.Notes[profile] = note
		}
	}
	return copy
}
