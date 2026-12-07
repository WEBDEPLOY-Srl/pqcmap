// SPDX-License-Identifier: Apache-2.0

package names

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzCaddyfileNames(f *testing.F) {
	f.Add([]byte("example.invalid {\n tls { curves x25519 }\n}\n"))
	f.Add([]byte("import *.conf\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		op := &fakeOpener{files: map[string]string{CaddyfilePath: string(data)}}
		var result Result
		fuzzcheck.CheckAllocations(t, data, 48, 1<<20, func() { result = Caddyfile(op) })
		if len(result.Names)+len(result.Wildcards) > maxNameCandidates {
			t.Fatalf("Caddyfile names=%d wildcards=%d; cap %d", len(result.Names), len(result.Wildcards), maxNameCandidates)
		}
	})
}

func FuzzCaddyJSONNames(f *testing.F) {
	f.Add([]byte(`{"apps":{"http":{"servers":{"s":{"listen":[":443"],"routes":[]}}}}`))
	f.Add([]byte("{"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		op := &fakeOpener{files: map[string]string{CaddyJSONGlob: string(data)}}
		var result Result
		fuzzcheck.CheckAllocations(t, data, 256, 1<<20, func() { result = CaddyJSON(op, false) })
		if len(result.Names)+len(result.Wildcards) > maxNameCandidates {
			t.Fatalf("Caddy JSON names=%d wildcards=%d; cap %d", len(result.Names), len(result.Wildcards), maxNameCandidates)
		}
	})
}

func FuzzNginxNames(f *testing.F) {
	f.Add([]byte("server { server_name example.invalid; }\n"))
	f.Add([]byte("server_name $host *.invalid;\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		op := &fakeOpener{files: map[string]string{NginxFiles[0]: string(data)}}
		var result Result
		fuzzcheck.CheckAllocations(t, data, 32, 1<<20, func() { result = Nginx(op) })
		if len(result.Names)+len(result.Wildcards) > maxNameCandidates {
			t.Fatalf("nginx names=%d wildcards=%d; cap %d", len(result.Names), len(result.Wildcards), maxNameCandidates)
		}
	})
}

func FuzzPostfixNames(f *testing.F) {
	f.Add([]byte("myhostname = mail.example.invalid\n"))
	f.Add([]byte("myhostname = $mydomain\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		op := &fakeOpener{files: map[string]string{PostfixMainCF: string(data)}}
		var result Result
		fuzzcheck.CheckAllocations(t, data, 24, 1<<20, func() { result = Postfix(op) })
		if len(result.Names)+len(result.Wildcards) > maxNameCandidates {
			t.Fatalf("Postfix names=%d wildcards=%d; cap %d", len(result.Names), len(result.Wildcards), maxNameCandidates)
		}
	})
}
