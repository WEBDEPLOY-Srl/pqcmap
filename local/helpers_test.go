// SPDX-License-Identifier: Apache-2.0
package local

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/discover"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// fixture runs the real path walk on a tree mounted under base: every
// absolute path and root the audit uses is prefixed with base.
type fixture struct {
	base string
	mu   *sync.Mutex
	// opened and globbed record the unprefixed paths the audit asked for.
	opened, globbed *[]string
}

func newFixture(t *testing.T, files map[string]string) fixture {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := fixture{base: base, mu: &sync.Mutex{}, opened: &[]string{}, globbed: &[]string{}}
	for p, content := range files {
		f.write(t, p, content, 0o644)
	}
	return f
}

func (f fixture) path(p string) string { return f.base + p }

func (f fixture) write(t *testing.T, p, content string, mode os.FileMode) {
	t.Helper()
	full := f.path(p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) symlink(t *testing.T, target, p string) {
	t.Helper()
	full := f.path(p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, full); err != nil {
		t.Fatal(err)
	}
}

func (f fixture) roots(roots []string) []string {
	out := make([]string, len(roots))
	for i, r := range roots {
		out[i] = f.base + r
	}
	return out
}

func (f fixture) Open(p string, roots []string) (*os.File, string, discover.Reason, error) {
	f.mu.Lock()
	*f.opened = append(*f.opened, p)
	f.mu.Unlock()
	file, resolved, reason, err := discover.OpenUnderRoots(f.base+p, f.roots(roots))
	return file, strings.TrimPrefix(resolved, f.base), reason, err
}

func (f fixture) Glob(pattern string, roots []string) discover.GlobResult {
	f.mu.Lock()
	*f.globbed = append(*f.globbed, pattern)
	f.mu.Unlock()
	res := discover.Glob(f.base+pattern, f.roots(roots))
	for i, m := range res.Matches {
		res.Matches[i] = strings.TrimPrefix(m, f.base)
	}
	if res.Err != nil {
		res.Err.Component = strings.TrimPrefix(res.Err.Component, f.base)
		res.Err.Detail = strings.ReplaceAll(res.Err.Detail, f.base, "")
	}
	return res
}

type fakePrivilege struct{ euid int }

func (p fakePrivilege) EUID() int        { return p.euid }
func (p fakePrivilege) ProcRoot() string { return "/nonexistent-proc" }

// call is one recorded program run.
type call struct {
	program Program
	args    []string
}

func (c call) argv() string { return c.program.String() + " " + strings.Join(c.args, " ") }

// recordingExec records every run and returns canned output.
type recordingExec struct {
	mu        sync.Mutex
	available map[Program]bool
	untrusted map[Program]error
	out       []byte
	err       error
	calls     []call
}

func (e *recordingExec) Available(p Program) bool { return e.available[p] }

func (e *recordingExec) Trusted(p Program) error { return e.untrusted[p] }

func (e *recordingExec) Run(_ context.Context, p Program, args []string) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, call{program: p, args: append([]string(nil), args...)})
	return append([]byte(nil), e.out...), e.err
}

func testOptions(f fixture, euid int) Options {
	return Options{
		Files: f, Privilege: fakePrivilege{euid: euid}, Profile: catalog.Pragmatic, Exec: &recordingExec{},
		DocURL: func(catalog.CheckID, catalog.Reason) string { return "https://example.org/doc" },
		// The fixture's directories live under the test's temporary
		// directory, which no safe-path rule would accept as a root.
		ValidateRoot: func(dir string) (string, error) { return dir, nil },
	}
}

func reasons(t *report.Target) []string {
	if t == nil {
		return nil
	}
	var out []string
	for _, f := range t.Findings {
		out = append(out, string(f.Reason))
	}
	sort.Strings(out)
	return out
}

func reasonsOf(check catalog.CheckID, t *report.Target) []string {
	var out []string
	for _, f := range t.Findings {
		if f.Check == check {
			out = append(out, string(f.Reason))
		}
	}
	sort.Strings(out)
	return out
}

func want(rs ...catalog.Reason) []string {
	out := make([]string, len(rs))
	for i, r := range rs {
		out[i] = string(r)
	}
	sort.Strings(out)
	return out
}

func equal(a, b []string) bool { return strings.Join(a, "\n") == strings.Join(b, "\n") }

func skipAsRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("permission fixtures need an unprivileged test user")
	}
}

func uncheckedReasons(us []report.Unchecked) []string {
	var out []string
	for _, u := range us {
		out = append(out, string(u.Reason)+" "+u.Subject)
	}
	sort.Strings(out)
	return out
}

// requireRootOwnedSystem skips tests that check the host's real programs
// when / or /usr is not owned by uid 0 as seen from the test, as in rootless
// containers and user-namespace sandboxes with unusual uid mappings.
func requireRootOwnedSystem(t *testing.T) {
	t.Helper()
	for _, dir := range []string{"/", "/usr"} {
		var st syscall.Stat_t
		if err := syscall.Stat(dir, &st); err != nil || st.Uid != 0 {
			t.Skipf("%s is not owned by uid 0 here (rootless or user-namespace sandbox); the real program checks need a root-owned system tree", dir)
		}
	}
}
