// SPDX-License-Identifier: Apache-2.0
package starttls

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/ldap"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/starttls"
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

func TestLDAPNegativeResultCodeIsObserved(t *testing.T) {
	for _, code := range []ldap.ResultCode{ldap.ResultUnwillingToPerform, 12345, 0x7fffffff} {
		findings := Offered(starttls.Observation{Protocol: catalog.UpgradeLDAP, Outcome: starttls.OfferNo, LDAPResultCode: code})
		if len(findings) != 1 || findings[0].Reason != catalog.ReasonSTARTTLSOfferedNo || findings[0].Observed[string(catalog.EvidenceLDAPResultCode)] != uint32(code) {
			t.Errorf("LDAP negative result %d finding = %#v", code, findings)
		}
	}
}
