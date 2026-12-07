// SPDX-License-Identifier: Apache-2.0

package dkim

import (
	"errors"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzDKIMRecord(f *testing.F) {
	f.Add([]byte("v=DKIM1; k=rsa; p=YWJj;"))
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxRecordBytes {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 32, 4<<20, func() { _, err = ParseRecord(string(b)) })
		if err != nil && !errors.Is(err, ErrRecordCap) && !errors.Is(err, ErrMalformedRecord) {
			t.Fatalf("rejection lacks typed DKIM error: %T %v", err, err)
		}
	})
}

func FuzzInspectKey(f *testing.F) {
	f.Add([]byte{1, 2, 3})
	f.Add(make([]byte, 32))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxRecordBytes {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 32, 4<<20, func() { _, err = (Record{KeyType: KeyRSA, PublicKey: b}).InspectKey() })
		if err != nil && !errors.Is(err, ErrMalformedKey) {
			t.Fatalf("untyped key inspection error: %T %v", err, err)
		}
	})
}
