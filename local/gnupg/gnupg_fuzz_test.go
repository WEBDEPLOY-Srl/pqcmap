// SPDX-License-Identifier: Apache-2.0

package gnupg

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzGnuPGColonOutput(f *testing.F) {
	f.Add([]byte("pub:u:3072:1:0123456789ABCDEF:1760000000:1790000000:::::scESC:\n"))
	f.Add([]byte("uid:escaped data is discarded\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var listing Listing
		fuzzcheck.CheckAllocations(t, data, 32, 2<<20, func() { listing = Parse(data) })
		if len(listing.Keys) > maxKeys {
			t.Fatal("parser exceeded key cap")
		}
	})
}
