// SPDX-License-Identifier: Apache-2.0

package tlsprobe

import (
	"crypto/tls"
	"fmt"
)

func ParseResult(raw string) (Result, error) {
	value := Result(raw)
	switch value {
	case Accepted, Rejected, Inconclusive:
		return value, nil
	default:
		return "", fmt.Errorf("unknown TLS probe result %q", raw)
	}
}
func (value *Result) UnmarshalText(data []byte) error {
	parsed, err := ParseResult(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

func ParseTLSVersion(raw string) (TLSVersion, error) {
	value := TLSVersion(raw)
	switch value {
	case TLSVersion10, TLSVersion11, TLSVersion12, TLSVersion13:
		return value, nil
	default:
		return "", fmt.Errorf("unknown TLS version %q", raw)
	}
}
func (value *TLSVersion) UnmarshalText(data []byte) error {
	parsed, err := ParseTLSVersion(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}
func tlsVersionFor(version uint16) TLSVersion {
	switch version {
	case tls.VersionTLS10:
		return TLSVersion10
	case tls.VersionTLS11:
		return TLSVersion11
	case tls.VersionTLS12:
		return TLSVersion12
	case tls.VersionTLS13:
		return TLSVersion13
	default:
		return ""
	}
}

func ParseClassification(raw string) (Classification, error) {
	value := Classification(raw)
	switch value {
	case ClassificationHybridConfirmed, ClassificationPQCOnly, ClassificationClassicalOnly, ClassificationUnknown:
		return value, nil
	default:
		return "", fmt.Errorf("unknown TLS classification %q", raw)
	}
}
func (value *Classification) UnmarshalText(data []byte) error {
	parsed, err := ParseClassification(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}
