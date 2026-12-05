// SPDX-License-Identifier: Apache-2.0
package catalog

type Detection struct {
	Scheme      string     `json:"scheme"`
	Ports       []PortHint `json:"ports"`
	Banners     []string   `json:"banners"`
	TLS         bool       `json:"tls"`
	STARTTLS    string     `json:"starttls"`
	ConfigFiles []string   `json:"configFiles"`
	// RootOnly globs are attempted only when the effective uid is 0.
	RootOnly []string `json:"rootOnly"`
	Roots    []string `json:"roots"`
	Packages []string `json:"packages"`
	Binaries []string `json:"binaries"`
}
type PortHint struct {
	Port  int    `json:"port"`
	Proto string `json:"proto"`
	Hint  string `json:"hint"`
}
