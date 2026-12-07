// SPDX-License-Identifier: Apache-2.0
package local

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func TestReadOnceBoundAndWipe(t *testing.T) {
	data, err := readOnce(strings.NewReader(strings.Repeat("a", 64)), 64)
	if err != nil || len(data) != 64 || cap(data) != 65 {
		t.Fatalf("exact bound: len %d cap %d err %v", len(data), cap(data), err)
	}
	wipe(data)
	for _, b := range data[:cap(data)] {
		if b != 0 {
			t.Fatal("wipe left bytes")
		}
	}
	if _, err := readOnce(strings.NewReader(strings.Repeat("a", 65)), 64); err == nil {
		t.Fatal("bound plus one accepted")
	} else {
		var tooLarge *discover.ErrTooLarge
		if !errors.As(err, &tooLarge) {
			t.Fatalf("error %v", err)
		}
	}
}

func TestOutsideRootDetailAvoidsBareCurrentDirectory(t *testing.T) {
	a := &auditor{}
	a.note("server.crt", discover.ReasonPathOutsideRoots, nil, false)
	if len(a.unchecked) != 1 || strings.Contains(a.unchecked[0].Detail, "pass --allow-root .") {
		t.Fatalf("outside-root detail=%v", a.unchecked)
	}
	workingDirectory, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(a.unchecked[0].Detail, filepath.ToSlash(workingDirectory)) {
		t.Fatalf("outside-root detail lacks current directory: %v", a.unchecked[0].Detail)
	}
}

func TestJWKSRunnerValidatesItsDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keyset")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "keys.json")
	if err := os.WriteFile(p, []byte(`{"keys":[{"kty":"EC","kid":"a","crv":"P-256","x":"AA","y":"AA"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	opened := 0
	res := RunJWKSFile(context.Background(), Options{
		Path: p, Privilege: fakePrivilege{euid: 1000},
		Files: countingFiles{opened: &opened},
	})
	if res.Target != nil || opened != 0 || len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedPathOutsideRoots ||
		!strings.HasPrefix(res.Unchecked[0].Detail, "unsafe jwks-file directory: ") || !strings.HasSuffix(res.Unchecked[0].Detail, " is group/other-writable") {
		t.Fatalf("result %+v opened %d", res, opened)
	}
}

// countingFiles counts opens and fails them.
type countingFiles struct{ opened *int }

func (c countingFiles) Open(string, []string) (*os.File, string, discover.Reason, error) {
	*c.opened++
	return nil, "", discover.ReasonNotFound, &discover.PathError{Reason: discover.ReasonNotFound}
}

func (c countingFiles) Glob(string, []string) discover.GlobResult { return discover.GlobResult{} }
