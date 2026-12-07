// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func TestStartTLSRequestBytes(t *testing.T) {
	want := []byte{0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16, '1', '.', '3', '.', '6', '.', '1', '.', '4', '.', '1', '.', '1', '4', '6', '6', '.', '2', '0', '0', '3', '7'}
	if got := []byte(StartTLSRequestWire); !bytes.Equal(got, want) || len(got) != 31 {
		t.Fatalf("StartTLSRequestWire = % x (%d bytes)", got, len(got))
	}
	if got := []byte(UnbindRequestWire); !bytes.Equal(got, []byte{0x30, 0x05, 0x02, 0x01, 0x02, 0x42, 0x00}) {
		t.Fatalf("UnbindRequestWire = % x", got)
	}
}

func TestParseExtendedResponse(t *testing.T) {
	positive := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00}
	if got, err := ParseExtendedResponse(positive); err != nil || got != ResultSuccess {
		t.Fatalf("positive result = %d, %v", got, err)
	}
	negative := []byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x35, 0x04, 0x00, 0x04, 0x00}
	if got, err := ParseExtendedResponse(negative); err != nil || got != ResultUnwillingToPerform {
		t.Fatalf("negative result = %d, %v", got, err)
	}
}

func TestParseExtendedResponseAcceptsUnknownNonZeroCodes(t *testing.T) {
	for _, test := range []struct {
		name string
		code []byte
		want uint64
	}{
		{name: "unlisted", code: []byte{118}, want: 118},
		{name: "vendor code", code: []byte{0x30, 0x39}, want: 12345},
		{name: "maximum positive four-byte code", code: []byte{0x7f, 0xff, 0xff, 0xff}, want: 0x7fffffff},
	} {
		t.Run(test.name, func(t *testing.T) {
			got, err := ParseExtendedResponse(makeResponse(test.code, nil))
			if err != nil || uint64(got) != test.want {
				t.Fatalf("result code = %d, %v; want %d", got, err, test.want)
			}
		})
	}
}

func TestLDAPBounds(t *testing.T) {
	for _, wire := range [][]byte{
		{0x30, 0x80},
		{0x30, 0x84, 0xff, 0xff, 0xff, 0xff},
		{0x30, 0x01, 0x1f},
		append([]byte{0x30, 0x82, 0x10, 0x01}, make([]byte, MaxResponseBytes+1)...),
		makeDeepResponse(50),
		makeWideResponse(MaxTLVs),
		makeResponse([]byte{0, 0, 0, 0, 53}, nil),
	} {
		if _, err := ParseExtendedResponse(wire); !errors.Is(err, ErrParseError) {
			t.Fatalf("invalid response of %d bytes returned %v; want ErrParseError", len(wire), err)
		}
	}
	if got, err := ParseExtendedResponse(makeResponse([]byte{0, 0, 0, 53}, nil)); err != nil || got != ResultUnwillingToPerform {
		t.Fatalf("four-byte result code = %d, %v", got, err)
	}
	var exactCap []byte
	for size := 0; size <= MaxResponseBytes; size++ {
		candidate := makeResponseWithDiagnostic([]byte{0}, size)
		if len(candidate) == MaxResponseBytes {
			exactCap = candidate
			break
		}
	}
	if len(exactCap) != MaxResponseBytes {
		t.Fatal("failed to construct exact response cap twin")
	}
	if got, err := ParseExtendedResponse(exactCap); err != nil || got != ResultSuccess {
		t.Fatalf("exact response cap = %d, %v", got, err)
	}
}

func makeTLV(tag byte, value []byte) []byte {
	header := []byte{tag}
	if len(value) < 128 {
		header = append(header, byte(len(value)))
	} else {
		var encoded [4]byte
		length := len(value)
		count := 0
		for length > 0 {
			encoded[len(encoded)-1-count] = byte(length)
			length >>= 8
			count++
		}
		header = append(header, byte(0x80|count))
		header = append(header, encoded[len(encoded)-count:]...)
	}
	return append(header, value...)
}

func makeResponse(code, extras []byte) []byte {
	return makeResponseWithFields(code, extras, nil)
}

func makeResponseWithDiagnostic(code []byte, diagnosticSize int) []byte {
	return makeResponseWithFields(code, nil, make([]byte, diagnosticSize))
}

func makeResponseWithFields(code, extras, diagnosticValue []byte) []byte {
	result := makeTLV(byte(TagEnumerated), code)
	matched := makeTLV(byte(TagOctetString), nil)
	diagnostic := makeTLV(byte(TagOctetString), diagnosticValue)
	responseContent := append(append(append(result, matched...), diagnostic...), extras...)
	response := makeTLV(byte(TagExtendedResponse), responseContent)
	messageContent := append(makeTLV(byte(TagInteger), []byte{1}), response...)
	return makeTLV(byte(TagSequence), messageContent)
}

func makeDeepResponse(depth int) []byte {
	control := makeTLV(byte(TagOctetString), nil)
	for range depth {
		control = makeTLV(0xa0, control)
	}
	messageContent := append(makeTLV(byte(TagInteger), []byte{1}), makeResponse([]byte{0}, nil)[5:]...)
	messageContent = append(messageContent, control...)
	return append([]byte{byte(TagSequence), byte(len(messageContent))}, messageContent...)
}

func makeWideResponse(limit int) []byte {
	var extra []byte
	for range limit {
		extra = append(extra, byte(TagOctetString), 0)
	}
	return makeResponse([]byte{0}, extra)
}

func FuzzLDAPTLV(f *testing.F) {
	f.Add([]byte{0x30, 0x0c, 0x02, 0x01, 0x01, 0x78, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00})
	f.Add([]byte{0x30, 0x80})
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, raw, 16, 1<<20, func() {
			_, err = ParseExtendedResponse(raw)
		})
		if err != nil {
			if !errors.Is(err, ErrParseError) {
				t.Fatalf("rejection lacks ErrParseError: %T %v", err, err)
			}
			return
		}
	})
}
