// SPDX-License-Identifier: Apache-2.0

//go:build !unix && !windows

package cli

import (
	"errors"
	"io"
	"os"
)

func openOperatorFile(path string, maxBytes int64) (io.ReadCloser, error) {
	if maxBytes < 0 {
		return nil, errors.New("negative operator input limit")
	}
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if before.Mode()&os.ModeSymlink != 0 || !before.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return nil, err
	}
	if !after.Mode().IsRegular() {
		_ = file.Close()
		return nil, errors.New("not a regular file")
	}
	if !os.SameFile(before, after) {
		_ = file.Close()
		return nil, errors.New("file changed during open")
	}
	return &boundedOperatorFile{file: file, reader: operatorInputReader{reader: file, remaining: maxBytes}}, nil
}
