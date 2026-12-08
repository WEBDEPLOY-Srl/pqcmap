// SPDX-License-Identifier: Apache-2.0

package openvpnconfig

import (
	"fmt"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

const bodyMarker = "SENTINELBODY0123456789"

func FuzzOpenVPNConfig(f *testing.F) {
	for _, seed := range []string{
		"server 192.0.2.0 255.255.255.0\ntls-version-min 1.2\ntls-groups X25519MLKEM768:secp384r1\n",
		"client\ntls-crypt-v2 client.key\ncert client.crt\n",
		"tls-server\ndh dh2048.pem\necdh-curve prime256v1\nconfig common.conf\n",
		"client\n<tls-crypt>\n-----BEGIN OpenVPN Static key V1-----\nAAAA\n-----END OpenVPN Static key V1-----\n</tls-crypt>\n",
		"client\n<connection>\nremote vpn.example.org 1194\ntls-crypt a.key\n</connection>\n",
		"--tls-version-min \"1.3\" or-highest\n",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		observation, includes, err := ParseWithState(data, "", "")
		if err != nil && observation.Complete {
			t.Fatal("rejected input retained complete state")
		}
		if len(data) > 1<<20 && err == nil {
			t.Fatal("oversized input parsed successfully")
		}
		if len(observation.Contexts) > 1 || len(includes) > 10000 {
			t.Fatalf("contexts=%d includes=%d exceed parser bounds", len(observation.Contexts), len(includes))
		}
		if err != nil {
			return
		}
		// An inline block body never influences the result, whatever it holds.
		statements, statementErr := tlsconf.SourceStatements(data, tlsconf.SoftwareOpenVPN)
		if statementErr != nil {
			return
		}
		withBlock := append(append([]byte(nil), data...), []byte("\n<ca>\n"+bodyMarker+"\n</ca>\n")...)
		again, againIncludes, againErr := ParseWithState(withBlock, "", "")
		if againErr != nil {
			return
		}
		if rendered := fmt.Sprintf("%+v %+v", again, againIncludes); strings.Contains(rendered, bodyMarker) {
			t.Fatal("inline block body reached the observation")
		}
		if len(statements) > 0 && len(again.Contexts) != len(observation.Contexts) {
			t.Fatal("inline block changed the number of TLS contexts")
		}
	})
}

func TestOpenVPNRejectsOversizedInputWithTypedError(t *testing.T) {
	data := make([]byte, (1<<20)+1)
	observation, _, err := ParseWithState(data, "", "")
	if err == nil || observation.Complete || err != tlsconf.ErrConfigInput {
		t.Fatalf("oversized parse: complete=%t err=%v", observation.Complete, err)
	}
}

func TestOpenVPNBlockBodyIsDroppedBeforeParsing(t *testing.T) {
	data := []byte("client\n<key>\n" + bodyMarker + "\ntls-version-min 1.0\n</key>\ntls-version-min 1.3\n")
	statements, err := tlsconf.SourceStatements(data, tlsconf.SoftwareOpenVPN)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(statements, "\n"), bodyMarker) {
		t.Fatalf("block body kept in statements: %q", statements)
	}
	observation, _, err := ParseWithState(data, "", "")
	if err != nil || len(observation.Contexts) != 1 || observation.Contexts[0].MinVersion != catalog.VersionTLS13 {
		t.Fatalf("body directive leaked into the parse: err=%v observation=%+v", err, observation.Contexts)
	}
}

func TestOpenVPNUnterminatedBlockIsATypedError(t *testing.T) {
	_, _, err := ParseWithState([]byte("client\n<tls-crypt>\nAAAA\n"), "", "")
	if err != tlsconf.ErrConfigInlineBlock {
		t.Fatalf("err=%v; want ErrConfigInlineBlock", err)
	}
}

func TestOpenVPNCapsAreSurfacedNotDropped(t *testing.T) {
	long := "client\ntls-version-min " + strings.Repeat("1", 64<<10) + "\n"
	if observation, _, err := ParseWithState([]byte(long), "", ""); err == nil || observation.Complete {
		t.Fatalf("over-long line accepted: complete=%t err=%v", observation.Complete, err)
	}
	many := strings.Repeat("push-peer-info\n", 10001)
	if observation, _, err := ParseWithState([]byte(many), "", ""); err == nil || observation.Complete {
		t.Fatalf("directive cap not surfaced: complete=%t err=%v", observation.Complete, err)
	}
}
