// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"encoding/binary"
	"testing"
)

func TestDNSKEYRFC3110RSAExponentAndModulus(t *testing.T) {
	rdata := []byte{1, 1, 3, byte(AlgorithmRSASHA256)}
	rdata = append(rdata, 1, 3)
	modulus := make([]byte, 256)
	modulus[0] = 0x80
	rdata = append(rdata, modulus...)
	key, err := ParseDNSKEY(rdata)
	if err != nil {
		t.Fatal(err)
	}
	if key.RSABits != 2048 || key.Protocol != 3 || key.KeyTag == 0 {
		t.Fatalf("DNSKEY=%+v", key)
	}
	if _, err := ParseDNSKEY([]byte{1, 1, 3, byte(AlgorithmRSASHA256), 0, 0}); err == nil {
		t.Fatal("accepted empty RSA exponent or modulus")
	}
}

func TestParseDSFields(t *testing.T) {
	rdata := make([]byte, 36)
	binary.BigEndian.PutUint16(rdata, 0x1234)
	rdata[2] = byte(AlgorithmECDSAP384SHA384)
	rdata[3] = byte(DigestSHA256)
	d, err := ParseDS(rdata)
	if err != nil {
		t.Fatal(err)
	}
	if d.KeyTag != 0x1234 || d.Algorithm != AlgorithmECDSAP384SHA384 || d.DigestType != DigestSHA256 || len(d.Digest) != 32 {
		t.Fatalf("DS=%+v", d)
	}
	if _, err := ParseDS([]byte{0, 1, 2}); err == nil {
		t.Fatal("accepted short DS")
	}
}
