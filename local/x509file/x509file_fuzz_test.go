// SPDX-License-Identifier: Apache-2.0

package x509file

import (
	"errors"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzX509PEMAndDER(f *testing.F) {
	f.Add([]byte("-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n"))
	f.Add([]byte{0x30, 0x00})
	f.Add([]byte("not a certificate"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var certificates Certificates
		var err error
		fuzzcheck.CheckAllocations(t, data, 128, 1<<20, func() {
			certificates, err = ParseCertificates(data)
		})
		if err != nil {
			if !errors.Is(err, ErrNoCertificate) {
				t.Fatalf("untyped rejection: %T: %v", err, err)
			}
			return
		}
		if certificates.Leaf == nil || len(certificates.Chain) > maxCertificates-1 || certificates.Omitted > maxCertificates {
			t.Fatalf("invalid bounded certificate result: %#v", certificates)
		}
	})
}
