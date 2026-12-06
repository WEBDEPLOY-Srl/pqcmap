// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

const operatorFileFlags = os.O_RDONLY | syscall.O_NOFOLLOW | syscall.O_NONBLOCK | syscall.O_NOCTTY | syscall.O_CLOEXEC

const (
	targetsFileMaxBytes  int64 = 1 << 20
	storedReportMaxBytes int64 = 32 << 20
	MaxNmapXMLBytes      int64 = 16 << 20
	operatorStdinPath          = "-"
)

var ErrInputTooLarge = errors.New("operator input exceeds configured size limit")
var stdin io.Reader = os.Stdin

type boundedOperatorFile struct {
	file   *os.File
	reader operatorInputReader
}

type operatorInputReader struct {
	reader    io.Reader
	remaining int64
}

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

func (reader *boundedOperatorFile) Read(buffer []byte) (int, error) {
	return reader.reader.Read(buffer)
}

func (reader *operatorInputReader) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	if reader.remaining > 0 {
		if int64(len(buffer)) > reader.remaining {
			buffer = buffer[:reader.remaining]
		}
		n, err := reader.reader.Read(buffer)
		reader.remaining -= int64(n)
		return n, err
	}
	var extra [1]byte
	n, err := reader.reader.Read(extra[:])
	if n > 0 {
		return 0, ErrInputTooLarge
	}
	if err == io.EOF {
		return 0, io.EOF
	}
	if err != nil {
		return 0, fmt.Errorf("read operator input: %w", err)
	}
	return 0, nil
}

func (reader *boundedOperatorFile) Close() error { return reader.file.Close() }

func readOperatorBytes(reader io.Reader, maxBytes int64) ([]byte, error) {
	if maxBytes < 0 {
		return nil, errors.New("negative operator input limit")
	}
	return io.ReadAll(&operatorInputReader{reader: reader, remaining: maxBytes})
}
