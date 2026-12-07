// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzDNSMessage(f *testing.F) {
	seed, _, _ := BuildQuery("example.test", TypeTXT)
	f.Add(responseForQuery(seed, 0x8180))
	f.Add([]byte{0, 0, 0, 0, 0, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxMessage {
			t.Skip()
		}
		var id uint16
		if len(b) >= 2 {
			id = binary.BigEndian.Uint16(b)
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 32, 4<<20, func() { _, err = ParseMessage(b, id, "example.test", TypeTXT) })
		if err != nil && !errors.Is(err, ErrMalformed) {
			t.Fatalf("rejection lacks ErrMalformed: %T %v", err, err)
		}
	})
}
func FuzzResolvConf(f *testing.F) {
	f.Add([]byte("nameserver 192.0.2.53\n"))
	f.Add([]byte("# fixture\noptions timeout:1\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > 64<<10 {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 24, 4<<20, func() { _, err = ResolverFromFile(b) })
		if err != nil && !errors.Is(err, ErrResolverConfigCap) && !errors.Is(err, ErrResolverConfigMalformed) {
			t.Fatalf("rejection lacks typed resolver error: %T %v", err, err)
		}
	})
}

func FuzzParseDNSKEY(f *testing.F) {
	f.Add([]byte{1, 1, 3, 15, 1, 2, 3})
	f.Add([]byte("short"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxMessage {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 32, 4<<20, func() { _, err = ParseDNSKEY(b) })
		if err != nil && !errors.Is(err, ErrMalformedRecord) && !errors.Is(err, ErrCapExceeded) {
			t.Fatalf("untyped DNSKEY error: %T %v", err, err)
		}
	})
}

func FuzzParseDS(f *testing.F) {
	f.Add([]byte{0, 1, 8, 2, 1, 2, 3})
	f.Add([]byte("short"))
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxMessage {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, b, 32, 4<<20, func() { _, err = ParseDS(b) })
		if err != nil && !errors.Is(err, ErrMalformedRecord) && !errors.Is(err, ErrCapExceeded) {
			t.Fatalf("untyped DS error: %T %v", err, err)
		}
	})
}
