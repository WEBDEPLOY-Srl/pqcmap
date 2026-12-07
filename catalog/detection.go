// SPDX-License-Identifier: Apache-2.0

package catalog

import "fmt"

type Detection struct {
	Scheme      Scheme          `json:"scheme"`
	Ports       []PortHint      `json:"ports"`
	Prelude     Prelude         `json:"prelude,omitempty"`
	Banners     []string        `json:"banners"`
	TLS         bool            `json:"tls"`
	STARTTLS    UpgradeProtocol `json:"starttls"`
	ConfigFiles []string        `json:"configFiles"`
	// RootOnly globs are attempted only when the effective uid is 0.
	RootOnly []string `json:"rootOnly"`
	Roots    []string `json:"roots"`
	Packages []string `json:"packages"`
	Binaries []string `json:"binaries"`
}

type Prelude string

const (
	// PreludeNone is the zero value; explicit `none` input is accepted as an alias.
	PreludeNone            Prelude = ""
	PreludeLDAPStartTLS    Prelude = "ldap-starttls"
	PreludePGSQLSSLRequest Prelude = "pgsql-sslrequest"
)

const preludeNoneAlias = "none"

func ParsePrelude(raw string) (Prelude, error) {
	value := Prelude(raw)
	switch value {
	case PreludeNone, Prelude(preludeNoneAlias):
		return PreludeNone, nil
	case PreludeLDAPStartTLS, PreludePGSQLSSLRequest:
		return value, nil
	default:
		return PreludeNone, fmt.Errorf("unknown discovery prelude %q", raw)
	}
}

func (value *Prelude) UnmarshalText(data []byte) error {
	parsed, err := ParsePrelude(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

type PortHint struct {
	Port  int             `json:"port"`
	Proto NetworkProtocol `json:"proto"`
	Hint  string          `json:"hint"`
}
