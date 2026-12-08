// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"encoding/hex"
	"errors"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzQUICLongHeader(f *testing.F) {
	f.Add([]byte{0xc0, 0, 0, 0, 1, 0, 0})
	f.Add(mustFuzzHex("c000000001088394c8f03e5157080844aabbccddeeff000000"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 2048 {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 16, 1<<20, func() { _, err = parseLongHeader(b) })
		if err != nil && !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrCapExceeded) {
			t.Fatalf("untyped header error %T %v", err, err)
		}
	})
}

func FuzzQUICFrames(f *testing.F) {
	f.Add([]byte{6, 0, 1, 2, 1})
	f.Add([]byte{0x1c, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxDatagram {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 32, 1<<20, func() { _, err = parseFrames(b) })
		if err != nil && !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrCapExceeded) {
			t.Fatalf("untyped frame error %T %v", err, err)
		}
	})
}

func FuzzServerHello(f *testing.F) {
	f.Add(serverHelloFixture())
	f.Add([]byte{2, 0, 0, 1, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxCryptoBytes {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 32, 1<<20, func() { _, err = parseServerHello(b) })
		if err != nil && !errors.Is(err, ErrServerHello) && !errors.Is(err, ErrCapExceeded) {
			t.Fatalf("untyped ServerHello error %T %v", err, err)
		}
	})
}

func FuzzRetry(f *testing.F) {
	f.Add([]byte("\xff\x00\x00\x00\x01\x00\x00"))
	f.Add(mustFuzzHex("ff000000010008f067a5502a4262b5746f6b656e"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxDatagram {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 24, 1<<20, func() {
			h, e := parseLongHeader(b)
			err = e
			if e == nil {
				err = verifyRetry(h, []byte{1}, h.DCID, false)
			}
		})
		if err != nil && !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrCapExceeded) {
			t.Fatalf("untyped Retry error %T %v", err, err)
		}
	})
}

func mustFuzzHex(s string) []byte { out, _ := hex.DecodeString(s); return out }
