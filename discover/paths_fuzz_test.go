// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"errors"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzCheckPattern(f *testing.F) {
	f.Add("/etc/ssh/sshd_config.d/*.conf")
	f.Add("/etc/**/private")
	f.Add("relative/../path")
	f.Fuzz(func(t *testing.T, pattern string) {
		if len(pattern) > 4096 {
			t.Skip()
		}
		var err error
		fuzzcheck.CheckAllocations(t, []byte(pattern), 8, 1<<20, func() {
			err = CheckPattern(pattern)
		})
		if err != nil && !errors.Is(err, ErrBadPattern) {
			t.Fatalf("untyped rejection: %T: %v", err, err)
		}
	})
}
