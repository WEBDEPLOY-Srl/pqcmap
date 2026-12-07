// SPDX-License-Identifier: Apache-2.0

package local

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

func BenchmarkTLSConfSplicedTreeLinear(b *testing.B) {
	const contextsPerFragment = 128
	for _, copies := range []int{1, 2, 4} {
		contexts := copies * contextsPerFragment
		b.Run("contexts="+itoa(contexts), func(b *testing.B) {
			base := b.TempDir()
			write := func(name, content string) {
				full := filepath.Join(base, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
					b.Fatal(err)
				}
				if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
					b.Fatal(err)
				}
			}
			var root strings.Builder
			root.WriteString("http {\n")
			for i := 0; i < copies; i++ {
				root.WriteString("include /etc/nginx/conf.d/shared.conf;\n")
			}
			root.WriteString("}\n")
			write("etc/nginx/nginx.conf", root.String())
			var shared strings.Builder
			for i := 0; i < contextsPerFragment; i++ {
				shared.WriteString("server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; }\n")
			}
			write("etc/nginx/conf.d/shared.conf", shared.String())
			fixture := fixture{base: base, mu: &sync.Mutex{}, opened: &[]string{}, globbed: &[]string{}}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				result := tlsConfRun(catalog.ToolNginxConfig, fixture, "/etc/nginx/nginx.conf")
				if result.Target == nil || len(result.Target.Errors) > 0 {
					b.Fatalf("audit failed: %+v", result.Target)
				}
			}
		})
	}
}
