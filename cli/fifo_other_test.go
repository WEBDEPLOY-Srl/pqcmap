// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package cli

import "testing"

func createFIFO(t *testing.T, _ string, _ uint32) {
	t.Helper()
	t.Skip("FIFO tests require Unix")
}

func createFIFOOrSkip(t *testing.T, _ string, _ uint32) {
	t.Helper()
	t.Skip("FIFO tests require Unix")
}
