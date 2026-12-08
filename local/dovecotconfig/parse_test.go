// SPDX-License-Identifier: Apache-2.0

package dovecotconfig

import (
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func FuzzDovecotConfig(f *testing.F) {
	for _, seed := range []string{
		"ssl = yes\nssl_min_protocol = TLSv1.2\n",
		"!include_try conf.d/*.conf\nssl_curve_list = X25519MLKEM768:secp384r1\n",
		"ssl = no\n!include_try conf.d/optional.conf\n",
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
		if len(observation.Contexts) > 1 {
			t.Fatalf("context count %d exceeds Dovecot parser bound", len(observation.Contexts))
		}
	})
}

func TestDovecotRejectsOversizedInputWithTypedError(t *testing.T) {
	data := make([]byte, (1<<20)+1)
	observation, _, err := ParseWithState(data, "", "")
	if err == nil || observation.Complete || err != tlsconf.ErrConfigInput {
		t.Fatalf("oversized parse: complete=%t err=%v", observation.Complete, err)
	}
}

func TestMalformedDovecotIncludeReturnsIncompleteObservation(t *testing.T) {
	data := []byte(strings.ToUpper(string(tlsconf.DovecotInclude)))
	observation, _, err := ParseWithState(data, "", "")
	if err == nil || observation.Complete {
		t.Fatalf("malformed include: complete=%t err=%v; want incomplete error", observation.Complete, err)
	}
}
