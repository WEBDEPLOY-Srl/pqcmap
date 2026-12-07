// SPDX-License-Identifier: Apache-2.0

package catalog

var startTLSOfferedCheck = check(CheckSTARTTLSOffered, "STARTTLS availability", []int{2},
	spec(ReasonSTARTTLSOfferedYes, "STARTTLS is available", Pass, AnchorAdvisory2, Pass, AnchorAdvisory2),
	spec(ReasonSTARTTLSOfferedNo, "STARTTLS is not available; plaintext only", Fail, AnchorAdvisory2, Fail, AnchorAdvisory2),
	spec(ReasonSTARTTLSOfferedInconclusive, "STARTTLS availability could not be determined", Error, AnchorUnset, Error, AnchorUnset),
)
