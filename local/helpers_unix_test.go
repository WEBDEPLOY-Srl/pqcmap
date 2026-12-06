// SPDX-License-Identifier: Apache-2.0

//go:build unix

package local

import (
	"syscall"
	"testing"
)

func requireRootOwnedSystem(t *testing.T) {
	t.Helper()
	for _, dir := range []string{"/", "/usr"} {
		var st syscall.Stat_t
		if err := syscall.Stat(dir, &st); err != nil || st.Uid != 0 {
			t.Skipf("%s is not owned by uid 0 here (rootless or user-namespace sandbox); the real program checks need a root-owned system tree", dir)
		}
	}
}
