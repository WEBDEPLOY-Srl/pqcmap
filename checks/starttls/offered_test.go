// SPDX-License-Identifier: Apache-2.0
package starttls

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/starttls"
)

func TestOfferedEmitsEveryOutcome(t *testing.T) {
	for _, tc := range []struct {
		outcome starttls.OfferOutcome
		reason  catalog.Reason
	}{
		{starttls.OfferYes, catalog.ReasonSTARTTLSOfferedYes},
		{starttls.OfferNo, catalog.ReasonSTARTTLSOfferedNo},
		{starttls.OfferInconclusive, catalog.ReasonSTARTTLSOfferedInconclusive},
	} {
		got := Offered(starttls.Observation{Outcome: tc.outcome})
		if len(got) != 1 || got[0].Reason != tc.reason {
			t.Errorf("%s emitted %+v", tc.outcome, got)
		}
	}
}
