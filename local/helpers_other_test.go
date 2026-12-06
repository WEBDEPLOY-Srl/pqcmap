// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package local

import "testing"

func requireRootOwnedSystem(t *testing.T) {
	t.Helper()
	t.Skip("real system program checks require Unix")
}
