// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"syscall"
)

func TestOpenOperatorFileEnforcesMaxPlusOneAndRegularNoFollow(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "input")
	if err := os.WriteFile(path, []byte("1234"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err := openOperatorFile(path, 4)
	if err != nil {
		t.Fatal(err)
	}
	data, err := io.ReadAll(file)
	_ = file.Close()
	if err != nil || string(data) != "1234" {
		t.Fatalf("exact limit read = %q, %v", data, err)
	}
	if err := os.WriteFile(path, []byte("12345"), 0600); err != nil {
		t.Fatal(err)
	}
	file, err = openOperatorFile(path, 4)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(file)
	_ = file.Close()
	if !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("max+1 error = %v, want ErrInputTooLarge", err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	if _, err := openOperatorFile(link, 4); err == nil {
		t.Fatal("symlink accepted")
	}
}

func TestOpenTargetsSizeBoundaryOnRegularFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "targets.txt")
	data := bytes.Repeat([]byte("x"), int(targetsFileMaxBytes))
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	input, err := openOperatorFile(path, targetsFileMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(input)
	_ = input.Close()
	if err != nil || len(got) != len(data) {
		t.Fatalf("exact target file size read=%d error=%v", len(got), err)
	}
	if err := os.WriteFile(path, append(data, 'x'), 0600); err != nil {
		t.Fatal(err)
	}
	input, err = openOperatorFile(path, targetsFileMaxBytes)
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.ReadAll(input)
	_ = input.Close()
	if !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("max+1 target file error=%v", err)
	}
}

func TestOpenOperatorFileRejectsFIFOWithoutBlocking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pipe")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := openOperatorFile(path, 16); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("FIFO accepted")
		}
	case <-time.After(time.Second):
		t.Fatal("FIFO open blocked")
	}
}

func TestReadOperatorBytesAcceptsLimitAndRejectsMaxPlusOne(t *testing.T) {
	limit := int(targetsFileMaxBytes)
	data := bytes.Repeat([]byte("x"), limit)
	got, err := readOperatorBytes(bytes.NewReader(data), int64(limit))
	if err != nil || len(got) != limit {
		t.Fatalf("exact limit returned %d bytes, %v", len(got), err)
	}
	got, err = readOperatorBytes(bytes.NewReader(append(data, 'x')), int64(limit))
	if !errors.Is(err, ErrInputTooLarge) {
		t.Fatalf("max+1 returned %d bytes, %v", len(got), err)
	}
}
