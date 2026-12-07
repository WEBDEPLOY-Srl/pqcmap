// SPDX-License-Identifier: Apache-2.0

package software

import (
	"bufio"
	"io"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// dpkg database location and approved root.
var (
	DPKGStatus = "/var/lib/dpkg/status"
	DPKGRoots  = []string{"/var/lib/dpkg"}
)

const (
	maxStatusLine  = 64 << 10
	maxStatusBytes = 64 << 20
	dpkgInstalled  = "install ok installed"
)

// dpkgField names the status fields that are read.
type dpkgField string

const (
	dpkgPackage dpkgField = "Package"
	dpkgStatus  dpkgField = "Status"
	dpkgVersion dpkgField = "Version"
)

// DPKG streams the status file and returns the installed versions of the
// wanted packages. present is false when the status file does not open.
// truncated is set when the file exceeds 64 MiB.
func DPKG(op Opener, wanted map[string]bool) (out []report.Software, present, truncated bool) {
	f := op.Open(DPKGStatus, DPKGRoots)
	if f == nil {
		return nil, false, false
	}
	defer f.Close()
	return parseDPKG(f, wanted)
}

func parseDPKG(r io.Reader, wanted map[string]bool) (out []report.Software, present, truncated bool) {
	lr := &io.LimitedReader{R: r, N: maxStatusBytes + 1}
	br := bufio.NewReaderSize(lr, 64<<10)
	var pkg, status, version string
	flush := func() {
		if pkg != "" && wanted[pkg] && status == dpkgInstalled && len(out) < MaxPackages {
			out = append(out, newSoftware(pkg, version, report.SoftwareSourceDPKG))
		}
		pkg, status, version = "", "", ""
	}
	for {
		line, err := br.ReadString('\n')
		if len(line) > maxStatusLine {
			line = ""
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			flush()
		} else if line[0] != ' ' && line[0] != '\t' {
			key, value, ok := strings.Cut(line, ":")
			if ok {
				value = strings.TrimSpace(value)
				switch dpkgField(key) {
				case dpkgPackage:
					pkg = value
				case dpkgStatus:
					status = value
				case dpkgVersion:
					version = value
				}
			}
		}
		if err != nil {
			flush()
			return out, true, lr.N <= 0
		}
	}
}
