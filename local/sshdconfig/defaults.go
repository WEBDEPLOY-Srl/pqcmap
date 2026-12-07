// SPDX-License-Identifier: Apache-2.0

package sshdconfig

import (
	"strconv"
	"strings"
)

// Version is an OpenSSH major.minor release.
type Version struct{ Major, Minor int }

func (v Version) String() string { return strconv.Itoa(v.Major) + "." + strconv.Itoa(v.Minor) }

func (v Version) less(o Version) bool {
	return v.Major < o.Major || v.Major == o.Major && v.Minor < o.Minor
}

// ParseVersion extracts major.minor from a package version such as
// "1:9.2p1-2+deb12u3" or "10.6p1-1". ok is false when no version is found.
func ParseVersion(raw string) (Version, bool) {
	if i := strings.IndexByte(raw, ':'); i >= 0 {
		raw = raw[i+1:]
	}
	majorText, rest, found := strings.Cut(raw, ".")
	if !found {
		return Version{}, false
	}
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	major, err1 := strconv.Atoi(majorText)
	minor, err2 := strconv.Atoi(rest[:end])
	if err1 != nil || err2 != nil || major < 0 || minor < 0 || major > 99 || minor > 99 {
		return Version{}, false
	}
	return Version{major, minor}, true
}

// Defaults are the upstream sshd defaults of one release range, transcribed
// from myproposal.h (KEX_SERVER_KEX and KEX_DEFAULT_PK_ALG) at each portable
// release tag V_9_0_P1 to V_10_6_P1. Distribution patches and system-wide
// crypto policies are not modelled; --sshd-T reports the effective lists.
type Defaults struct {
	From, To          Version
	KEX               []string
	HostKeyAlgorithms []string
}

var (
	kex90 = []string{
		"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
	}
	kex99 = []string{
		"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256",
		"curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256",
	}
	kex100 = []string{
		"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521",
	}
	hostKeyAlgs90 = []string{
		"ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com", "ecdsa-sha2-nistp384-cert-v01@openssh.com",
		"ecdsa-sha2-nistp521-cert-v01@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com",
		"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "rsa-sha2-512", "rsa-sha2-256",
	}
	hostKeyAlgs103 = []string{
		"ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com", "ecdsa-sha2-nistp384-cert-v01@openssh.com",
		"ecdsa-sha2-nistp521-cert-v01@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com",
		"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
		"rsa-sha2-512", "rsa-sha2-256",
	}
	hostKeyAlgs106 = []string{
		"ssh-ed25519-cert-v01@openssh.com", "ecdsa-sha2-nistp256-cert-v01@openssh.com", "ecdsa-sha2-nistp384-cert-v01@openssh.com",
		"ecdsa-sha2-nistp521-cert-v01@openssh.com", "sk-ssh-ed25519-cert-v01@openssh.com", "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
		"webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", "rsa-sha2-512-cert-v01@openssh.com", "rsa-sha2-256-cert-v01@openssh.com",
		"ssh-mldsa44-ed25519-cert",
		"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256@openssh.com",
		"rsa-sha2-512", "rsa-sha2-256", "ssh-mldsa44-ed25519",
	}
)

// DefaultsTable covers OpenSSH 9.0 to 10.6, oldest first.
var DefaultsTable = []Defaults{
	{From: Version{9, 0}, To: Version{9, 8}, KEX: kex90, HostKeyAlgorithms: hostKeyAlgs90},
	{From: Version{9, 9}, To: Version{9, 9}, KEX: kex99, HostKeyAlgorithms: hostKeyAlgs90},
	{From: Version{10, 0}, To: Version{10, 2}, KEX: kex100, HostKeyAlgorithms: hostKeyAlgs90},
	{From: Version{10, 3}, To: Version{10, 5}, KEX: kex100, HostKeyAlgorithms: hostKeyAlgs103},
	{From: Version{10, 6}, To: Version{10, 6}, KEX: kex100, HostKeyAlgorithms: hostKeyAlgs106},
}

// Selection says how the defaults row was chosen.
type Selection string

const (
	SelectionExact      Selection = "table_row"
	SelectionBelowTable Selection = "below_table"
	SelectionAboveTable Selection = "above_table"
	SelectionUnknown    Selection = "version_unknown"
)

// DefaultsFor returns the row for v. An unknown or older version uses the
// oldest row (the most conservative assumption: no ML-KEM); a newer version
// uses the newest row.
func DefaultsFor(v Version, known bool) (Defaults, Version, Selection) {
	first, last := DefaultsTable[0], DefaultsTable[len(DefaultsTable)-1]
	switch {
	case !known:
		return first, first.From, SelectionUnknown
	case v.less(first.From):
		return first, first.From, SelectionBelowTable
	case last.To.less(v):
		return last, last.To, SelectionAboveTable
	}
	for _, row := range DefaultsTable {
		if !v.less(row.From) && !row.To.less(v) {
			return row, v, SelectionExact
		}
	}
	return first, first.From, SelectionUnknown
}

// knownKEX and knownHostKeyAlgorithms are the names wildcards in a plain or
// "^"/"+" list expand against: the union of every defaults row and the
// algorithms OpenSSH 10.6 supports (ssh -Q kex, ssh -Q HostKeyAlgorithms).
var (
	knownKEX = union(kex90, kex99, kex100, []string{
		"diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1", "diffie-hellman-group-exchange-sha1", "mlkem768nistp256-sha256",
	})
	knownHostKeyAlgorithms = union(hostKeyAlgs90, hostKeyAlgs103, hostKeyAlgs106, []string{
		"ssh-rsa", "ssh-rsa-cert-v01@openssh.com", "ssh-dss", "ssh-dss-cert-v01@openssh.com",
	})
)

func union(lists ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range lists {
		for _, name := range list {
			if !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
	}
	return out
}
