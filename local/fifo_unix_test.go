// SPDX-License-Identifier: Apache-2.0

//go:build unix

package local

import (
	"syscall"
	"testing"
)

func createFIFO(t *testing.T, path string, mode uint32) {
	t.Helper()
	if err := syscall.Mkfifo(path, mode); err != nil {
		t.Skipf("mkfifo unavailable: %v", err)
	}
}
