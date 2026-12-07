// SPDX-License-Identifier: Apache-2.0

package caddyfile

import (
	"io/fs"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

type fuzzSource []byte

func (source fuzzSource) ReadFile(string) ([]byte, error) { return source, nil }
func (fuzzSource) Glob(string) ([]string, error)          { return nil, fs.ErrNotExist }

func FuzzCaddyfileConfig(f *testing.F) {
	f.Add([]byte("example.invalid {\n tls { curves x25519mlkem768 }\n}\n"))
	f.Add([]byte("import {"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var cfg Config
		fuzzcheck.CheckAllocations(t, data, 128, 1<<20, func() { cfg = ParseCaddyfile(fuzzSource(data), "main") })
		if len(cfg.Sites) > maxSites || len(cfg.Problems) > maxProblems {
			t.Fatal("parser exceeded declared output caps")
		}
	})
}

func FuzzCaddyJSONConfig(f *testing.F) {
	f.Add([]byte(`{"apps":{"http":{"servers":{}}}}`))
	f.Add([]byte("{"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var cfg Config
		fuzzcheck.CheckAllocations(t, data, 256, 1<<20, func() { cfg = ParseJSON(data, "fuzz.json") })
		if len(cfg.Sites) > maxSites || len(cfg.KeyTypePolicies) > maxSites || len(cfg.Problems) > maxProblems {
			t.Fatal("parser exceeded declared output caps")
		}
	})
}
