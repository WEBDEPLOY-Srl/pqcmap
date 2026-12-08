// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
)

func TestParseFramesAndCryptoCaps(t *testing.T) {
	data := []byte{byte(FrameCrypto), 0, 3, 1, 2, 3, byte(FramePing), byte(FrameAck), 0, 0, 0, 0}
	frames, err := parseFrames(data)
	if err != nil || len(frames) != 3 {
		t.Fatalf("frames=%v err=%v", frames, err)
	}
	joined, err := reassembleCrypto(frames)
	if err != nil || string(joined) != "\x01\x02\x03" {
		t.Fatalf("crypto=%x err=%v", joined, err)
	}
	tooMuch := []byte{byte(FrameCrypto), 0, 0x80, 0, 0x40, 1}
	if _, err := parseFrames(tooMuch); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("cap err=%v", err)
	}
}

func TestFrameCountCap(t *testing.T) {
	frames := make([]byte, MaxFrames+1)
	for i := range frames {
		frames[i] = byte(FramePing)
	}
	if _, err := parseFrames(frames); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("frame cap error=%v", err)
	}
}

func TestPaddingOctetsDoNotCountAsFrames(t *testing.T) {
	data := append(make([]byte, 10_000), byte(FrameCrypto), 0, 1, 0x42)
	frames, err := parseFrames(data)
	if err != nil || len(frames) != 1 || frames[0].Type != FrameCrypto || !equalBytes(frames[0].Data, []byte{0x42}) {
		t.Fatalf("padding plus CRYPTO: frames=%+v err=%v", frames, err)
	}
}

func TestACKRangesAreConsumedAndBounded(t *testing.T) {
	frames, err := parseFrames([]byte{byte(FrameAck), 0, 0, 1, 0, 0, 0, byte(FramePing)})
	if err != nil || len(frames) != 2 || frames[1].Type != FramePing {
		t.Fatalf("frames=%+v err=%v", frames, err)
	}
	tooMany := []byte{byte(FrameAck), 0, 0, 0x41, 0x01, 0, 0, 0}
	if _, err := parseFrames(tooMany); !errors.Is(err, ErrAckRangesCap) {
		t.Fatalf("ACK range cap error=%v", err)
	}
}

func TestConnectionCloseReasonCap(t *testing.T) {
	if _, err := parseFrames([]byte{byte(FrameConnectionClose), 0, 0, 0x44, 0x01}); !errors.Is(err, ErrCloseReasonCap) {
		t.Fatalf("close reason cap error=%v", err)
	}
}

func TestCryptoAssemblyAcrossPackets(t *testing.T) {
	message := serverHelloFixture()
	assembly := newCryptoAssembly()
	first := Frame{Type: FrameCrypto, Offset: 0, Data: append([]byte(nil), message[:13]...)}
	partial, err := assembly.add([]Frame{first})
	if err != nil || len(partial) != 13 {
		t.Fatalf("partial len=%d err=%v", len(partial), err)
	}
	second := Frame{Type: FrameCrypto, Offset: 13, Data: append([]byte(nil), message[13:]...)}
	complete, err := assembly.add([]Frame{second})
	if err != nil || !equalBytes(complete, message) {
		t.Fatalf("complete=%x err=%v", complete, err)
	}
	if _, ok, err := serverHelloLength(complete); err != nil || !ok {
		t.Fatalf("ServerHello complete=%v err=%v", ok, err)
	}
}

func serverHelloFixture() []byte {
	body := make([]byte, 0, 64)
	body = append(body, 3, 3)
	body = append(body, make([]byte, 32)...)
	body = append(body, 3, 1, 2, 3, 0x13, 1, 0)
	var ext []byte
	ext = append(ext, 0, 51, 0, 6, 0, 0x1d, 0, 2, 1, 2)
	ext = append(ext, 0, 43, 0, 2, 3, 4)
	var n [2]byte
	binary.BigEndian.PutUint16(n[:], uint16(len(ext)))
	body = append(body, n[:]...)
	body = append(body, ext...)
	out := []byte{2, 0, 0, byte(len(body))}
	return append(out, body...)
}

func TestServerHelloGroupAndHRR(t *testing.T) {
	got, err := parseServerHello(serverHelloFixture())
	if err != nil || got.Group != catalog.GroupX25519 || got.GroupName != tlsprobe.Groups[4].Name || got.GroupID != uint16(tlsprobe.Groups[4].ID) {
		t.Fatalf("hello=%+v err=%v", got, err)
	}
	b := serverHelloFixture()
	copy(b[6:38], helloRetryRequestRandom[:])
	body := append([]byte(nil), b[4:len(b)-18]...)
	body = append(body, 0, 12, 0, 51, 0, 2, 0, 0x1d, 0, 43, 0, 2, 3, 4)
	b = []byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	b = append(b, body...)
	hrr, err := parseServerHello(b)
	if err != nil || !hrr.HelloRetryRequest {
		t.Fatalf("HRR=%+v err=%v", hrr, err)
	}
}

func TestServerHelloExtensionCap(t *testing.T) {
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0, 0x13, 1, 0)
	ext := make([]byte, MaxServerHelloExtensions*4+4)
	for i := 0; i < MaxServerHelloExtensions+1; i++ {
		offset := i * 4
		ext[offset], ext[offset+1] = 0x0a, 0x0a
		ext[offset+2], ext[offset+3] = 0, 0
	}
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], uint16(len(ext)))
	body = append(body, extLen[:]...)
	body = append(body, ext...)
	message := []byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	message = append(message, body...)
	if _, err := parseServerHello(message); !errors.Is(err, ErrCapExceeded) {
		t.Fatalf("extension cap error=%v", err)
	}
}

func TestParseLongHeaderAndRetryRules(t *testing.T) {
	original := mustHex(t, "8394c8f03e515708")
	retry := mustHex(t, "ff000000010008f067a5502a4262b5746f6b656e")
	tag, err := retryIntegrityTag(original, retry)
	if err != nil {
		t.Fatal(err)
	}
	retry = append(retry, tag...)
	h, err := parseLongHeader(retry)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyRetry(h, original, h.DCID, false); err != nil {
		t.Fatal(err)
	}
	if err := verifyRetry(h, original, h.DCID, true); !errors.Is(err, ErrMalformed) {
		t.Fatalf("second retry=%v", err)
	}
	bad := append([]byte(nil), retry...)
	bad[len(bad)-1] ^= 1
	bh, _ := parseLongHeader(bad)
	if err := verifyRetry(bh, original, bh.DCID, false); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad tag=%v", err)
	}
}

func TestVersionNegotiationAllowsFixedBitZero(t *testing.T) {
	dcid := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	scid := []byte{8, 7, 6, 5, 4, 3, 2, 1}
	packet := []byte{0x80, 0, 0, 0, 0, byte(len(dcid))}
	packet = append(packet, dcid...)
	packet = append(packet, byte(len(scid)))
	packet = append(packet, scid...)
	packet = append(packet, 0, 0, 0, 2)
	h, err := parseLongHeader(packet)
	if err != nil || h.Version != 0 || len(h.VersionNegotiation) != 1 || h.VersionNegotiation[0] != 2 {
		t.Fatalf("header=%+v err=%v", h, err)
	}
}

func TestRetryAcceptanceRejectsRequiredInvalidCases(t *testing.T) {
	original := mustHex(t, "8394c8f03e515708")
	clientSCID := mustHex(t, "0102030405060708")
	serverSCID := mustHex(t, "0807060504030201")
	valid := makeRetryPacket(t, original, clientSCID, serverSCID, []byte{1})
	parsed, err := parseLongHeader(valid)
	if err != nil || verifyRetry(parsed, original, clientSCID, false) != nil {
		t.Fatalf("valid Retry rejected: %v", err)
	}
	for name, packet := range map[string][]byte{
		"empty token": makeRetryPacket(t, original, clientSCID, serverSCID, nil),
		"same SCID":   makeRetryPacket(t, original, clientSCID, original, []byte{1}),
	} {
		t.Run(name, func(t *testing.T) {
			h, err := parseLongHeader(packet)
			if err != nil {
				t.Fatal(err)
			}
			if verifyRetry(h, original, clientSCID, false) == nil {
				t.Fatal("invalid Retry accepted")
			}
		})
	}
	if verifyRetry(parsed, original, mustHex(t, "0807060504030201"), false) == nil {
		t.Fatal("Retry with wrong client SCID accepted")
	}
	if verifyRetry(parsed, original, clientSCID, true) == nil {
		t.Fatal("second Retry accepted")
	}
	bad := append([]byte(nil), valid...)
	bad[len(bad)-1] ^= 1
	h, _ := parseLongHeader(bad)
	if verifyRetry(h, original, clientSCID, false) == nil {
		t.Fatal("invalid Retry integrity tag accepted")
	}
}

func makeRetryPacket(t *testing.T, odcid, dcid, scid, token []byte) []byte {
	t.Helper()
	out := []byte{0xf0, 0, 0, 0, 1, byte(len(dcid))}
	out = append(out, dcid...)
	out = append(out, byte(len(scid)))
	out = append(out, scid...)
	out = append(out, token...)
	tag, err := retryIntegrityTag(odcid, out)
	if err != nil {
		t.Fatal(err)
	}
	return append(out, tag...)
}
