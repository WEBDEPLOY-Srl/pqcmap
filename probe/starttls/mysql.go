// SPDX-License-Identifier: Apache-2.0

package starttls

import (
	"errors"
	"fmt"
	"net"

	"github.com/WEBDEPLOY-Srl/pqcmap/probe/mysql"
)

func mysqlPrelude(connection net.Conn) (preludeOutcome, error) {
	greeting, err := mysql.ReadGreeting(connection)
	if err != nil {
		return preludeOutcome{}, wrapMySQLParseError(err)
	}
	outcome := preludeOutcome{greeting: greeting.Version}
	if !mysql.HasCapability(greeting.Capabilities, mysql.ClientSSL) {
		return outcome, errNoSTARTTLS
	}
	outcome.offered = true
	outcome.capabilities = []string{string(mysql.CapabilityClientSSL)}
	request := mysql.SSLRequest()
	requestLength := int(request[0]) | int(request[1])<<8 | int(request[2])<<16
	if len(request) != 4+mysql.SSLRequestBytes || requestLength != mysql.SSLRequestBytes || request[3] != mysql.SSLSequence {
		return outcome, errors.New("invalid internal MySQL SSLRequest")
	}
	if err := writeCommand(connection, string(request)); err != nil {
		return outcome, err
	}
	return outcome, nil
}

func wrapMySQLParseError(err error) error {
	if errors.Is(err, mysql.ErrParseError) {
		return fmt.Errorf("%w: %v", errPreludeParse, err)
	}
	return err
}
