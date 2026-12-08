// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, value string) []byte {
	t.Helper()
	b, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRFC9001InitialKeyVector(t *testing.T) {
	c, s, err := initialSecrets(mustHex(t, "8394c8f03e515708"))
	if err != nil {
		t.Fatal(err)
	}
	for name, gotWant := range map[string][2][]byte{
		"client secret": {c.secret, mustHex(t, "c00cf151ca5be075ed0ebfb5c80323c4"+"2d6b7db67881289af4008f1f6c357aea")},
		"server secret": {s.secret, mustHex(t, "3c199828fd139efd216c155ad844cc81"+"fb82fa8d7446fa7d78be803acdda951b")},
		"client key":    {c.key, mustHex(t, "1f369613dd76d5467730efcbe3b1a22d")},
		"client iv":     {c.iv, mustHex(t, "fa044b2f42a3fd3b46fb255c")},
		"client hp":     {c.hp, mustHex(t, "9f50449e04a0e810283a1e9933adedd2")},
		"server key":    {s.key, mustHex(t, "cf3a5331653c364c88f0f379b6067e37")},
		"server iv":     {s.iv, mustHex(t, "0ac1493ca1905853b0bba03e")},
		"server hp":     {s.hp, mustHex(t, "c206b8d9b9f0f37644430b490eeaa314")},
	} {
		if !equalBytes(gotWant[0], gotWant[1]) {
			t.Errorf("%s mismatch: %x", name, gotWant[0])
		}
	}
}

func TestRFC9001RetryIntegrityVector(t *testing.T) {
	otag, err := retryIntegrityTag(mustHex(t, "8394c8f03e515708"), mustHex(t, "ff000000010008f067a5502a4262b5746f6b656e"))
	if err != nil {
		t.Fatal(err)
	}
	if !equalBytes(otag, mustHex(t, "04a265ba2eff4d829058fb3f0f2496ba")) {
		t.Fatalf("tag = %x", otag)
	}
}

func TestRFC9000AppendixA3PacketNumberDecoding(t *testing.T) {
	if got := decodePacketNumber(0x9b32, 2, 0xa82f30ea); got != 0xa82f9b32 {
		t.Fatalf("decoded PN=%#x, want %#x", got, uint64(0xa82f9b32))
	}
}
