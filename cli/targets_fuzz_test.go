// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzTargetsFile(f *testing.F) {
	f.Add([]byte("tls://example.invalid:443\n"))
	f.Add([]byte("host=server.invalid tls://example.invalid:443\n"))
	f.Add([]byte("host=\xff\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var targets []targetArg
		var err error
		fuzzcheck.CheckAllocations(t, data, 48, 1<<20, func() {
			targets, err = parseTargets(strings.NewReader(string(data)), 1000)
		})
		if err != nil {
			if !errors.Is(err, ErrInvalidTargetsFile) {
				t.Fatalf("rejection lacks ErrInvalidTargetsFile: %T %v", err, err)
			}
			return
		}
		if len(targets) > 1000 {
			t.Fatalf("returned %d targets; cap 1000", len(targets))
		}
	})
}
