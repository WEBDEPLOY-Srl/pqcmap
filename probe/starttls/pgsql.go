// SPDX-License-Identifier: Apache-2.0

package starttls

import (
	"errors"
	"io"
	"net"

	"github.com/WEBDEPLOY-Srl/pqcmap/probe/pgwire"
)

func pgsqlPrelude(connection net.Conn) (preludeOutcome, error) {
	if err := writeCommand(connection, pgwire.SSLRequestWire); err != nil {
		return preludeOutcome{}, err
	}
	var response [1]byte
	if _, err := io.ReadFull(connection, response[:]); err != nil {
		return preludeOutcome{}, err
	}
	parsed, err := pgwire.ParseSSLResponse(string(response[:]))
	if err != nil {
		return preludeOutcome{}, errors.New("invalid PostgreSQL SSLResponse")
	}
	outcome := preludeOutcome{pgsqlResponse: parsed}
	if parsed == pgwire.SSLResponseRefused {
		return outcome, errNoSTARTTLS
	}
	outcome.offered = true
	return outcome, nil
}
