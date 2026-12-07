// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"errors"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzReadNmapXML(f *testing.F) {
	f.Add([]byte(nmapDoc("")))
	f.Add([]byte("<not-xml"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var scan *NmapScan
		var err error
		fuzzcheck.CheckAllocations(t, data, 96, 1<<20, func() {
			scan, err = ReadNmapXML(strings.NewReader(string(data)))
		})
		if err != nil {
			if !errors.Is(err, ErrInvalidNmap) {
				t.Fatalf("untyped rejection: %T: %v", err, err)
			}
			return
		}
		if scan == nil || len(scan.Hosts) > MaxNmapHosts {
			t.Fatalf("invalid bounded scan: %#v", scan)
		}
	})
}
