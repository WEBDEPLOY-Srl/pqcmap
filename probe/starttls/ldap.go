// SPDX-License-Identifier: Apache-2.0

package starttls

import (
	"errors"
	"fmt"
	"net"

	"github.com/WEBDEPLOY-Srl/pqcmap/probe/ldap"
)

func ldapPrelude(connection net.Conn) (preludeOutcome, error) {
	if err := writeCommand(connection, ldap.StartTLSRequestWire); err != nil {
		return preludeOutcome{}, err
	}
	result, err := ldap.ReadExtendedResponse(connection)
	if err != nil {
		if errors.Is(err, ldap.ErrParseError) {
			return preludeOutcome{}, fmt.Errorf("%w: %v", errPreludeParse, err)
		}
		return preludeOutcome{}, err
	}
	outcome := preludeOutcome{ldapResultCode: result}
	if result == ldap.ResultSuccess {
		outcome.offered = true
		return outcome, nil
	}
	if err := writeCommand(connection, ldap.UnbindRequestWire); err != nil {
		return outcome, err
	}
	return outcome, errNoSTARTTLS
}
