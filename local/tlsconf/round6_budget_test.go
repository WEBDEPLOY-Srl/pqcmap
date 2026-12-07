// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"runtime"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

func TestRound6ConfCommandSummaryAllocationCeiling(t *testing.T) {
	for _, software := range []Software{SoftwareNginx, SoftwareApache, SoftwareHAProxy} {
		input := round6ConfCommandInput(software)
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		observation, _, err := ParseConfig(input, software)
		runtime.ReadMemStats(&after)
		if err != nil || !observation.Complete {
			t.Fatalf("%s command summary parse: observation=%+v error=%v", software, observation, err)
		}
		wantContexts := 1250
		if software == SoftwareApache {
			wantContexts++
		}
		if len(observation.Contexts) != wantContexts {
			t.Fatalf("%s contexts=%d; want %d", software, len(observation.Contexts), wantContexts)
		}
		allocated := after.TotalAlloc - before.TotalAlloc
		if allocated > 64<<20 {
			t.Fatalf("%s allocated %d bytes; ceiling 67108864", software, allocated)
		}
	}
}

func BenchmarkTLSConfCommandSummary(b *testing.B) {
	for _, software := range []Software{SoftwareNginx, SoftwareApache, SoftwareHAProxy} {
		input := round6ConfCommandInput(software)
		b.Run(string(software), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				if _, _, err := ParseConfig(input, software); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func round6ConfCommandInput(software Software) []byte {
	groups := string(catalog.GroupX25519MLKEM768) + ":" + string(catalog.GroupP384)
	var input strings.Builder
	if software == SoftwareNginx {
		input.WriteString(string(NginxBlockHTTP) + " {\n")
		for i := 0; i < 5000; i++ {
			input.WriteString(string(NginxSSLConfCommand) + " " + string(NginxCommandGroups) + " " + groups + ";\n")
		}
		for i := 0; i < 1250; i++ {
			input.WriteString(string(NginxBlockServer) + " { listen 443 " + string(NginxListenerTLS) + "; }\n")
		}
		input.WriteString("}\n")
	} else if software == SoftwareApache {
		for i := 0; i < 5000; i++ {
			input.WriteString(string(ApacheSSLOpenSSLConfCmd) + " " + string(ApacheCommandGroups) + " " + groups + "\n")
		}
		for i := 0; i < 1250; i++ {
			input.WriteString("<" + string(ApacheTagVirtualHost) + " *:443>\n" + string(ApacheSSLEngine) + " " + string(ApacheValueOn) + "\n</" + string(ApacheTagVirtualHost) + ">\n")
		}
	} else {
		input.WriteString(string(HAProxySectionGlobal) + "\n")
		for i := 0; i < 5000; i++ {
			input.WriteString(string(HAProxySSLDefaultBindOptions) + " ssl-min-ver " + string(catalog.VersionTLS13) + "\n")
		}
		input.WriteString(string(HAProxySectionFrontend) + " edge\n")
		for i := 0; i < 1250; i++ {
			input.WriteString(string(HAProxyKeywordBind) + " :443 " + string(HAProxyKeywordSSL) + "\n")
		}
	}
	return []byte(input.String())
}
