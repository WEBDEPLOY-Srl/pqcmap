// SPDX-License-Identifier: Apache-2.0

// Package software reads package versions from the dpkg and pacman
// databases for the packages the catalog declares. Versions are hints only
// and are never graded.
package software

import (
	"io"
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// Opener opens files and expands globs under approved roots. Open returns
// nil for anything that could not be opened; the opener records why.
type Opener interface {
	Open(path string, roots []string) io.ReadCloser
	ReadFile(path string, roots []string) []byte
	Glob(pattern string, roots []string) []string
}

const (
	maxField    = 128
	MaxPackages = 100
)

func newSoftware(pkg, version string, source report.SoftwareSource) report.Software {
	pkg = sanitize.Remote([]byte(pkg), maxField)
	version = sanitize.Remote([]byte(version), maxField)
	return report.Software{Package: pkg, Version: version, Source: source, Hint: Hint(pkg, version)}
}

// OpenSSH package names on Debian and Arch.
var openSSHPackages = map[string]bool{"openssh-server": true, "openssh-client": true, "openssh": true}

// Hint returns the informational note for a package version.
func Hint(pkg, version string) string {
	if !openSSHPackages[pkg] {
		return ""
	}
	major, minor, ok := upstreamVersion(version)
	if !ok {
		return ""
	}
	switch {
	case major < 9 || major == 9 && minor < 9:
		return "OpenSSH below 9.9 has no ML-KEM key exchange"
	case major < 10 || major == 10 && minor < 6:
		return "OpenSSH 9.9 to 10.5 has no ML-DSA host keys"
	}
	return ""
}

// upstreamVersion extracts major.minor from versions such as "1:9.6p1-3"
// or "10.2p1-1".
func upstreamVersion(v string) (int, int, bool) {
	if i := strings.IndexByte(v, ':'); i >= 0 {
		v = v[i+1:]
	}
	majorText, rest, ok := strings.Cut(v, ".")
	if !ok {
		return 0, 0, false
	}
	end := 0
	for end < len(rest) && rest[end] >= '0' && rest[end] <= '9' {
		end++
	}
	major, err1 := strconv.Atoi(majorText)
	minor, err2 := strconv.Atoi(rest[:end])
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	return major, minor, true
}
