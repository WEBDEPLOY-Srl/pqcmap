// SPDX-License-Identifier: Apache-2.0
package sshprobe

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
)

func TestParseKEXINITRejectsLengthAbove32BitInt(t *testing.T) {
	payload := make([]byte, 21)
	payload[0] = 20
	binary.BigEndian.PutUint32(payload[17:], 0x80000000)
	if _, err := parseKEXINIT(payload); !errors.Is(err, ErrMalformed) {
		t.Fatal("accepted name-list length that exceeds payload")
	}
}

func FuzzParseKEXINIT(f *testing.F) {
	valid := kex("curve25519-sha256", "ssh-ed25519")
	padding := int(valid[4])
	f.Add(valid[5 : len(valid)-padding])
	oversized := make([]byte, 21)
	oversized[0] = 20
	binary.BigEndian.PutUint32(oversized[17:], 0x80000000)
	f.Add(oversized)
	f.Fuzz(func(t *testing.T, payload []byte) {
		if len(payload) > 256<<10 {
			t.Skip()
		}
		var lists [][]string
		var err error
		fuzzcheck.CheckAllocations(t, payload, 64, 1<<20, func() {
			lists, err = parseKEXINIT(payload)
		})
		if err != nil {
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("rejection lacks ErrMalformed: %T %v", err, err)
			}
			return
		}
		if len(lists) != 10 {
			t.Fatalf("parsed %d name-lists; want 10", len(lists))
		}
		for _, list := range lists {
			length := 0
			for _, name := range list {
				length += len(name)
			}
			if length > 4096 || len(list) > 65536 {
				t.Fatalf("name-list output exceeds bounds: bytes=%d items=%d", length, len(list))
			}
		}
	})
}

func FuzzReadPacket(f *testing.F) {
	f.Add(packet([]byte{20}))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > (256<<10)+4 {
			t.Skip()
		}
		var payload []byte
		var err error
		fuzzcheck.CheckAllocations(t, wire, 8, 2<<20, func() {
			payload, err = readPacket(bytes.NewReader(wire))
		})
		if err != nil && !errors.Is(err, ErrMalformed) {
			t.Fatalf("rejection lacks ErrMalformed: %T %v", err, err)
		}
		if err == nil && len(payload) > 256<<10 {
			t.Fatalf("packet payload is %d bytes; limit %d", len(payload), 256<<10)
		}
	})
}

func FuzzReadIdentificationBanner(f *testing.F) {
	f.Add([]byte("SSH-2.0-example\r\n"))
	f.Add([]byte("SSH-2.0-\x1b[31mevil\x1b[0m\n"))
	f.Fuzz(func(t *testing.T, wire []byte) {
		if len(wire) > 4096 {
			t.Skip()
		}
		var line string
		var err error
		fuzzcheck.CheckAllocations(t, wire, 8, 1<<20, func() {
			line, err = readIdentification(bufio.NewReader(bytes.NewReader(wire)))
		})
		if err != nil && !errors.Is(err, ErrMalformed) {
			t.Fatalf("rejection lacks ErrMalformed: %T %v", err, err)
		}
		if err == nil {
			if len(line) > 4096 {
				t.Fatalf("banner length %d exceeds limit", len(line))
			}
			line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
			if strings.HasPrefix(line, "SSH-") {
				safe := sanitize.Remote([]byte(line), 255)
				if len(safe) > 255 || strings.ContainsAny(safe, "\x00\x1b\r\n") {
					t.Fatalf("unsafe banner: %q", safe)
				}
			}
		}
	})
}

func packet(payload []byte) []byte {
	pad := 4
	for (5+len(payload)+pad)%8 != 0 {
		pad++
	}
	n := len(payload) + pad + 1
	out := make([]byte, 4+n)
	binary.BigEndian.PutUint32(out, uint32(n))
	out[4] = byte(pad)
	copy(out[5:], payload)
	for i := len(out) - pad; i < len(out); i++ {
		out[i] = byte(i)
	}
	return out
}
func kex(kex, host string) []byte {
	p := []byte{20}
	p = append(p, make([]byte, 16)...)
	lists := []string{kex, host, "aes256-ctr", "aes256-ctr", "hmac-sha2-512", "hmac-sha2-512", "none", "none", "", ""}
	for _, s := range lists {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(s)))
		p = append(p, n[:]...)
		p = append(p, s...)
	}
	p = append(p, 0, 0, 0, 0, 0)
	return packet(p)
}
func fake(t *testing.T, banner string, response []byte, wait, closeEarly bool) string {
	t.Helper()
	ln, e := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	go func() {
		c, e := ln.Accept()
		if e != nil {
			return
		}
		defer c.Close()
		defer ln.Close()
		r := bufio.NewReader(c)
		_, _ = r.ReadString('\n')
		_, _ = io.WriteString(c, banner+"\r\n")
		if closeEarly {
			return
		}
		if wait {
			c.SetReadDeadline(time.Now().Add(time.Second))
			if _, e = readPacket(r); e != nil {
				return
			}
		}
		_, _ = c.Write(response)
	}()
	return ln.Addr().String()
}
func TestReadsCommonServerProfiles(t *testing.T) {
	cases := []struct {
		name, banner, kex, host string
		want                    string
	}{
		{"OpenSSH 10.6 defaults", "SSH-2.0-OpenSSH_10.6p2", "mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256", "ssh-mldsa44-ed25519,ssh-ed25519,rsa-sha2-512", "mlkem768x25519-sha256"},
		{
			name: "fleet pinned", banner: "SSH-2.0-OpenSSH_10.0",
			kex: "sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org," +
				"diffie-hellman-group16-sha512,diffie-hellman-group18-sha512,diffie-hellman-group-exchange-sha256",
			host: "ssh-ed25519,rsa-sha2-512,rsa-sha2-256", want: "sntrup761x25519-sha512@openssh.com",
		},
		{"Debian 11", "SSH-2.0-OpenSSH_8.4", "curve25519-sha256", "ssh-ed25519,rsa-sha2-256", "curve25519-sha256"},
		{"Dropbear", "SSH-2.0-dropbear_2024.86", "curve25519-sha256,diffie-hellman-group14-sha256", "ssh-ed25519", "curve25519-sha256"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr := fake(t, tc.banner, kex(tc.kex, tc.host), false, false)
			o, e := Scan(t.Context(), addr, time.Second)
			if e != nil {
				t.Fatal(e)
			}
			if o.PredictedSelection[SelectionKEX] != tc.want {
				t.Fatalf("prediction %q, want %q", o.PredictedSelection[SelectionKEX], tc.want)
			}
			if o.Banner != tc.banner {
				t.Fatalf("banner %q", o.Banner)
			}
		})
	}
}

func TestCipherAndMACOfferListsAreDeduplicated(t *testing.T) {
	addr := fake(t, "SSH-2.0-OpenSSH_10.6", kex("mlkem768x25519-sha256", "ssh-ed25519"), false, false)
	o, err := Scan(t.Context(), addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(o.CiphersOffered, []string{"aes256-ctr"}) {
		t.Fatalf("ciphers = %v", o.CiphersOffered)
	}
	if !reflect.DeepEqual(o.MACsOffered, []string{"hmac-sha2-512"}) {
		t.Fatalf("MACs = %v", o.MACsOffered)
	}
}
func TestWaitsForClientKEXINIT(t *testing.T) {
	addr := fake(t, "SSH-2.0-OpenSSH_10.6", kex("mlkem768x25519-sha256", "ssh-mldsa44-ed25519"), true, false)
	o, e := Scan(t.Context(), addr, 150*time.Millisecond)
	if e != nil {
		t.Fatal(e)
	}
	if len(o.KEXOffered) != 1 || o.KEXOffered[0] != "mlkem768x25519-sha256" {
		t.Fatalf("unexpected KEX: %+v", o)
	}
}

func TestClientIdentificationUsesConfiguredVersion(t *testing.T) {
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	clientBanner := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		line, _ := reader.ReadString('\n')
		clientBanner <- line
		_, _ = io.WriteString(conn, "SSH-2.0-test\r\n")
		_, _ = conn.Write(kex("curve25519-sha256", "ssh-ed25519"))
	}()
	_, err = ScanWithOptions(t.Context(), Options{Address: listener.Addr().String(), Timeout: time.Second, ClientVersion: "test-build"})
	if err != nil {
		t.Fatal(err)
	}
	if got := <-clientBanner; got != "SSH-2.0-pqcmap_test-build\r\n" {
		t.Fatalf("client banner %q", got)
	}
}

func TestFallbackReplyTimeoutKeepsTimeoutCode(t *testing.T) {
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = reader.ReadString('\n')
		_, _ = io.WriteString(conn, "SSH-2.0-test\r\n")
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		_, _ = readPacket(reader)
		var one [1]byte
		_, _ = conn.Read(one[:])
	}()
	obs, err := Scan(t.Context(), listener.Addr().String(), 50*time.Millisecond)
	if err == nil || obs.ErrorCode != codes.CodeTimeout {
		t.Fatalf("error=%v, observation=%+v", err, obs)
	}
}
func TestHostileBannerAndLargeNameListAreBounded(t *testing.T) {
	banner := "SSH-2.0-\x1b[31mevil\x1b[0m" + strings.Repeat("x", 2000)
	addr := fake(t, banner, kex(strings.Repeat("a", 100<<10), "ssh-ed25519"), false, false)
	o, e := Scan(t.Context(), addr, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	if len(o.Banner) > 255 || strings.ContainsAny(o.Banner, "\x1b\r\n") {
		t.Fatalf("unsafe banner: %q", o.Banner)
	}
	if len(o.KEXOffered) != 1 || len(o.KEXOffered[0]) > 64 {
		t.Fatalf("large name-list not bounded: %d entries", len(o.KEXOffered))
	}
}

func TestCommonOpenSSHNamesAreNotReportedUnknown(t *testing.T) {
	fields := []string{
		"ext-info-s,kex-strict-s-v00@openssh.com,mlkem1024nistp384-sha384",
		"ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256,sk-ecdsa-sha2-nistp256@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,webauthn-sk-ecdsa-sha2-nistp256@openssh.com,webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,sk-ssh-ed25519,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com,webauthn-sk-ssh-ed25519@openssh.com,webauthn-sk-ssh-ed25519-cert-v01@openssh.com,rsa-sha2-512-cert-v01@openssh.com",
		"aes128-gcm@openssh.com,aes192-ctr", "aes128-gcm@openssh.com,aes192-ctr",
		"hmac-sha1,umac-64@openssh.com", "hmac-sha1,umac-64@openssh.com",
		"zlib@openssh.com", "zlib@openssh.com", "", "",
	}
	addr := fake(t, "SSH-2.0-OpenSSH_10.6", kexFromFields(fields), false, false)
	obs, err := Scan(t.Context(), addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if len(obs.Unknown) != 0 {
		t.Fatalf("known OpenSSH names reported unknown: %v", obs.Unknown)
	}
	if !reflect.DeepEqual(obs.CiphersOffered, []string{"aes128-gcm@openssh.com", "aes192-ctr"}) {
		t.Fatalf("ciphers: %v", obs.CiphersOffered)
	}
	if !reflect.DeepEqual(obs.MACsOffered, []string{"hmac-sha1", "umac-64@openssh.com"}) {
		t.Fatalf("MACs: %v", obs.MACsOffered)
	}
}

func kexFromFields(fields []string) []byte {
	payload := []byte{20}
	payload = append(payload, make([]byte, 16)...)
	for _, value := range fields {
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(value)))
		payload = append(payload, size[:]...)
		payload = append(payload, value...)
	}
	payload = append(payload, 0, 0, 0, 0, 0)
	return packet(payload)
}
func TestMalformedKEXAndEarlyClose(t *testing.T) {
	for _, tc := range []struct {
		name  string
		body  []byte
		early bool
		want  codes.ErrorCode
	}{{"malformed", packet([]byte{21}), false, codes.CodeKEXINITInvalid}, {"early close", nil, true, codes.CodeKEXINITInvalid}} {
		t.Run(tc.name, func(t *testing.T) {
			addr := fake(t, "SSH-2.0-OpenSSH_10.6", tc.body, false, tc.early)
			o, e := Scan(t.Context(), addr, time.Second)
			if e == nil {
				t.Fatal("expected probe error")
			}
			if o.ErrorCode != tc.want {
				t.Fatalf("error code %q", o.ErrorCode)
			}
		})
	}
}

func TestClientKEXINITUsesAnAlignedPacket(t *testing.T) {
	wire := clientKEXINIT()
	packetLength := int(binary.BigEndian.Uint32(wire[:4]))
	if packetLength+4 != len(wire) {
		t.Fatalf("packet length %d, wire length %d", packetLength, len(wire))
	}
	if len(wire)%8 != 0 {
		t.Fatalf("client KEXINIT wire length %d is not block aligned", len(wire))
	}
}

func TestPartialKEXINITTimeoutDoesNotSendClientFallback(t *testing.T) {
	listener, err := net.Listen(string(catalog.NetworkTCP), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	fallbackSeen := make(chan bool, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			fallbackSeen <- false
			return
		}
		defer conn.Close()
		reader := bufio.NewReader(conn)
		_, _ = reader.ReadString('\n')
		_, _ = io.WriteString(conn, "SSH-2.0-test\r\n")
		_, _ = conn.Write([]byte{0, 0})
		_ = conn.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		var first [1]byte
		n, _ := conn.Read(first[:])
		fallbackSeen <- n != 0
	}()
	obs, err := Scan(t.Context(), listener.Addr().String(), 50*time.Millisecond)
	if err == nil || obs.ErrorCode != codes.CodeTimeout {
		t.Fatalf("partial KEXINIT error = %v, observation = %+v", err, obs)
	}
	if <-fallbackSeen {
		t.Fatal("sent client KEXINIT after consuming part of server packet")
	}
}
