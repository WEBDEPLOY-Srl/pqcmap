// SPDX-License-Identifier: Apache-2.0

package dkim

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseDKIMRSAEncodingsAndEd25519(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	for _, raw := range [][]byte{mustMarshalPKIX(t, &rsaKey.PublicKey), x509.MarshalPKCS1PublicKey(&rsaKey.PublicKey)} {
		record, err := ParseRecord("v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(raw))
		if err != nil {
			t.Fatal(err)
		}
		key, err := record.InspectKey()
		if err != nil {
			t.Fatal(err)
		}
		if key.Type != KeyRSA || key.RSABits != 1024 {
			t.Fatalf("RSA key=%+v", key)
		}
		if key.Encoding != EncodingSPKI && key.Encoding != EncodingPKCS1 {
			t.Fatalf("encoding=%v", key.Encoding)
		}
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	record, err := ParseRecord("v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub))
	if err != nil {
		t.Fatal(err)
	}
	key, err := record.InspectKey()
	if err != nil || key.Type != KeyEd25519 || key.Encoding != EncodingRaw {
		t.Fatalf("Ed25519 key=%+v err=%v", key, err)
	}
}

func TestDKIMRejectsBadTagsAndKeyLength(t *testing.T) {
	for _, raw := range []string{"k=rsa; v=DKIM1; p=YWJj", "v=DKIM1; v=DKIM1; p=YWJj", "v=DKIM1; k=ed25519; p=YWJj", "v=DKIM1; h=sha256"} {
		record, err := ParseRecord(raw)
		if err == nil && record.KeyType == KeyEd25519 {
			if _, err = record.InspectKey(); err == nil {
				t.Fatalf("accepted invalid Ed25519 key %q", raw)
			}
		} else if err == nil {
			t.Fatalf("accepted malformed DKIM record %q", raw)
		}
	}
	if _, err := ParseRecord("v=DKIM1; k=rsa; h=sha1; p=" + strings.Repeat("A", MaxRecordBytes)); err == nil {
		t.Fatal("accepted oversized DKIM key")
	}
}

func TestParseDKIMOptionalVersionAndUnknownTags(t *testing.T) {
	for _, raw := range []string{"p=; x-vendor=ignored", "v=DKIM1; x-vendor=ignored; p="} {
		if _, err := ParseRecord(raw); err != nil {
			t.Fatalf("ParseRecord(%q): %v", raw, err)
		}
	}
	for _, raw := range []string{"x-vendor=ignored; v=DKIM1; p=", "v=DKIM2; p=", "p=; p="} {
		if _, err := ParseRecord(raw); err == nil {
			t.Fatalf("ParseRecord(%q) unexpectedly passed", raw)
		}
	}
}

func mustMarshalPKIX(t *testing.T, key any) []byte {
	t.Helper()
	b, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
