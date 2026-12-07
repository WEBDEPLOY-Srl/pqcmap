// SPDX-License-Identifier: Apache-2.0

package software

import (
	"bytes"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func FuzzDPKG(f *testing.F) {
	f.Add([]byte("Package: openssh-server\nStatus: install ok installed\nVersion: 9.9p1-1\n\n"))
	f.Add([]byte("broken status record"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var out []report.Software
		var present, truncated bool
		fuzzcheck.CheckAllocations(t, data, 24, 1<<20, func() {
			out, present, truncated = parseDPKG(bytes.NewReader(data), openSSHPackages)
		})
		if !present || truncated {
			t.Fatal("bounded in-memory DPKG input unexpectedly incomplete")
		}
		if len(out) > MaxPackages {
			t.Fatalf("returned %d packages; cap %d", len(out), MaxPackages)
		}
	})
}

func FuzzPacmanDesc(f *testing.F) {
	f.Add([]byte("%NAME%\nopenssh\n\n%VERSION%\n9.9p1-1\n"))
	f.Add([]byte("%NAME%\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var name, version string
		fuzzcheck.CheckAllocations(t, data, 32, 1<<20, func() {
			name, version = parseDesc(data)
		})
		if len(name) > len(data) || len(version) > len(data) {
			t.Fatalf("descriptor values exceed input bound: name=%d version=%d input=%d", len(name), len(version), len(data))
		}
		if name != "" && !bytes.Contains(data, []byte(name)) || version != "" && !bytes.Contains(data, []byte(version)) {
			t.Fatal("descriptor values are not slices of the input")
		}
	})
}
