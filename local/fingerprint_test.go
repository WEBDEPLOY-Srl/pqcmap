// SPDX-License-Identifier: Apache-2.0
package local

import (
	"crypto/sha256"
	"encoding/pem"
	"fmt"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/local/x509file"
)

func TestCertificateFingerprintIsTheDERDigest(t *testing.T) {
	leafKey, leafPub := newKey(t, keyP384)
	leafPEM, leaf := certPEM(t, leafKey, leafPub, nil, nil)
	caKey, caPub := newKey(t, keyRSA2048)
	caPEM, _ := certPEM(t, caKey, caPub, nil, nil)
	want := fmt.Sprintf("%x", sha256.Sum256(leaf.Raw))
	block, _ := pem.Decode(leafPEM)
	for name, data := range map[string][]byte{
		"pem":       append([]byte(nil), leafPEM...),
		"pem chain": append(append([]byte(nil), leafPEM...), caPEM...),
		"der":       append([]byte(nil), block.Bytes...),
	} {
		certs, err := x509file.ParseCertificates(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if certs.Leaf.SHA256 != want {
			t.Errorf("%s: fingerprint %s, want sha256 of the DER %s", name, certs.Leaf.SHA256, want)
		}
	}
}
