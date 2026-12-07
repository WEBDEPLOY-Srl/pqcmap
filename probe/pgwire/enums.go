// SPDX-License-Identifier: Apache-2.0

package pgwire

import "fmt"

type SSLResponse string

const (
	SSLResponseAccepted SSLResponse = "S"
	SSLResponseRefused  SSLResponse = "N"
)

func ParseSSLResponse(raw string) (SSLResponse, error) {
	value := SSLResponse(raw)
	switch value {
	case SSLResponseAccepted, SSLResponseRefused:
		return value, nil
	default:
		return "", fmt.Errorf("unknown PostgreSQL SSLResponse %q", raw)
	}
}

func (value *SSLResponse) UnmarshalText(data []byte) error {
	parsed, err := ParseSSLResponse(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

const SSLRequestWire = "\x00\x00\x00\x08\x04\xd2\x16\x2f"
