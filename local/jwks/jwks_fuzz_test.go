// SPDX-License-Identifier: Apache-2.0

package jwks

import (
	"errors"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzJWKS(f *testing.F) {
	f.Add([]byte(`{"keys":[{"kty":"EC","crv":"P-384","x":"AA","y":"AA"}]}`))
	f.Add([]byte("{"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var set Set
		var err error
		fuzzcheck.CheckAllocations(t, data, 192, 1<<20, func() {
			set, err = Parse(data)
		})
		if err != nil {
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("untyped rejection: %T: %v", err, err)
			}
			return
		}
		if len(set.Keys)+len(set.Ungradable) > maxKeys || set.Omitted > maxKeys {
			t.Fatal("parser exceeded key cap")
		}
	})
}
