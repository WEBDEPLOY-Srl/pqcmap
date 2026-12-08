// SPDX-License-Identifier: Apache-2.0

package sshdconfig

// ValidAlgorithmList reports whether v is an algorithm list the OpenSSH
// client and server configuration accept: an optional "+", "-" or "^"
// modifier and comma-separated algorithm names or wildcard patterns.
func ValidAlgorithmList(v string) bool { return validList(v) }
