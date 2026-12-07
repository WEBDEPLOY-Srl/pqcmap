// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func FuzzProcNetTable(f *testing.F) {
	f.Add([]byte(procHeader + procLine(0, "0000000000000000FFFF00000A0200C0:0016", string(procStateTCPListen), 1000, 7)))
	f.Add([]byte("not a proc table\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		for _, ipv6 := range []bool{false, true} {
			var got []RawSocket
			var err error
			fuzzcheck.CheckAllocations(t, data, 16, 1<<20, func() {
				got, _, err = ProcNetTable(strings.NewReader(string(data)), report.SocketTCP, ipv6)
			})
			if err != nil {
				t.Fatalf("in-memory ProcNetTable error: %v", err)
			}
			if len(got) > MaxSockets {
				t.Fatalf("returned %d sockets; cap %d", len(got), MaxSockets)
			}
		}
	})
}
