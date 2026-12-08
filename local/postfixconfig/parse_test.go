// SPDX-License-Identifier: Apache-2.0

package postfixconfig

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func FuzzPostfixConfig(f *testing.F) {
	for _, seed := range []string{
		"smtpd_tls_protocols = >=TLSv1.2\n",
		"smtpd_tls_mandatory_protocols = !SSLv2, !SSLv3\n",
		"tls_eecdh_auto_curves = X25519MLKEM768:secp384r1\n",
		"submission inet n - y - - smtpd\n  -o smtpd_tls_mandatory_protocols=>=TLSv1.2\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		observation, _, err := ParseWithState(data, "", "")
		if err != nil && observation.Complete {
			t.Fatal("rejected input retained complete state")
		}
		if len(data) > 1<<20 && err == nil {
			t.Fatal("oversized input parsed successfully")
		}
		if len(observation.Contexts) > 256 {
			t.Fatalf("context count %d exceeds parser bound", len(observation.Contexts))
		}
	})
}

func TestPostfixRejectsOversizedInputWithTypedError(t *testing.T) {
	data := make([]byte, (1<<20)+1)
	observation, _, err := ParseWithState(data, "", "")
	if err == nil || observation.Complete || err != tlsconf.ErrConfigInput {
		t.Fatalf("oversized parse: complete=%t err=%v", observation.Complete, err)
	}
}
