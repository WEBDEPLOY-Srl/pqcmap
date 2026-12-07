// SPDX-License-Identifier: Apache-2.0

package sanitize

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzRemoteSanitizer(f *testing.F) {
	f.Add([]byte("line\r\nwith controls"))
	f.Add([]byte{0xff, 0x00, 0xe2, 0x80, 0xae})
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		const outputLimit = 512
		var got string
		fuzzcheck.CheckAllocations(t, data, 16, 1<<20, func() { got = Remote(data, outputLimit) })
		if len(got) > outputLimit {
			t.Fatalf("output is %d bytes; limit %d", len(got), outputLimit)
		}
	})
}
