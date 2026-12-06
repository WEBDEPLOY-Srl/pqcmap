// SPDX-License-Identifier: Apache-2.0

//go:build unix

package cli

import (
	"errors"
	"io"
	"os"
	"syscall"
)

const operatorFileFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_NOCTTY | syscall.O_CLOEXEC

func openOperatorFile(path string, maxBytes int64) (io.ReadCloser, error) {
	if maxBytes < 0 {
		return nil, errors.New("negative operator input limit")
	}
	file, err := os.OpenFile(path, operatorFileFlags, 0)
	if err != nil {
		return nil, err
	}
	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !info.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("not a regular file")
	}
	return &boundedOperatorFile{file: file, reader: operatorInputReader{reader: file, remaining: maxBytes}}, nil
}
