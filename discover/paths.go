// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"
)

// Bounds of the path walk and the component-wise glob (plan section 1.4a).
const (
	maxLinkHops        = 8
	maxLinkTarget      = 4096
	maxGlobWildcards   = 3
	maxDirEntries      = 4096
	dirBatch           = 256
	maxGlobMatches     = 256
	MaxConfigFileBytes = 1 << 20
	// Per-glob work budget across all levels of one expansion.
	maxGlobDirs    = 4096
	maxGlobEntries = 65536
)

// ErrInvalidPath reports a path that is not absolute, contains a NUL byte or
// contains a ".." component. A ".." component never reaches openat.
var ErrInvalidPath = errors.New("invalid path")

// ErrBadPattern reports a glob that is not absolute, uses "**", has more than
// three wildcard components or is not valid path.Match syntax.
var ErrBadPattern = errors.New("invalid glob pattern")

// ErrTooLarge is returned by ReadBounded when byte max+1 arrives.
type ErrTooLarge struct{ Max int64 }

func (e *ErrTooLarge) Error() string { return fmt.Sprintf("larger than %s", byteSize(e.Max)) }

func byteSize(n int64) string {
	switch {
	case n >= 1<<20 && n%(1<<20) == 0:
		return fmt.Sprintf("%d MiB", n>>20)
	case n >= 1<<10 && n%(1<<10) == 0:
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d bytes", n)
}

// ReadBounded reads r completely when it holds at most max bytes. It reads up
// to max+1 bytes so that a full-size input and a larger one are told apart.
func ReadBounded(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > max {
		return nil, &ErrTooLarge{Max: max}
	}
	return data, nil
}

// PathError describes why a path could not be opened. Component is the
// lexical path of the component that failed; Detail is a bounded,
// operator-facing explanation that never contains file content.
type PathError struct {
	Path      string
	Component string
	Reason    Reason
	Detail    string
	Err       error
}

func (e *PathError) Error() string {
	var b strings.Builder
	b.WriteString(e.Path)
	if e.Reason != ReasonNone {
		b.WriteString(": ")
		b.WriteString(string(e.Reason))
	}
	if e.Detail != "" {
		b.WriteString(": ")
		b.WriteString(e.Detail)
	}
	if e.Err != nil && e.Detail == "" {
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

func (e *PathError) Unwrap() error { return e.Err }

// UnsafeRootError rejects an operator-supplied root whose chain contains a
// directory that is group- or other-writable (sticky directories included).
type UnsafeRootError struct{ Dir, Component string }

func (e *UnsafeRootError) Error() string {
	return fmt.Sprintf("%s is group/other-writable", e.Component)
}

// DirStat carries the fstat fields callers of OpenDirUnderRoots need.
// syscall.Stat_t is not available on every GOOS, so the fields are copied.
type DirStat struct {
	Dev, Ino       uint64
	Mode, Uid, Gid uint32
}

// ChainStat is one component a walk opened: its lexical path and the mode
// and owner fstat reported on the walk's descriptor.
type ChainStat struct {
	Path string
	Mode uint32
	Uid  uint32
}

// GlobResult is the detailed form of GlobUnderRoots. Err names the first
// directory that blocked the expansion; Matches still holds everything found
// elsewhere.
type GlobResult struct {
	Matches          []string
	DirectoryMatches []string
	Truncated        bool
	TruncatedDetail  string
	Directories      int
	Entries          int
	Reason           Reason
	Err              *PathError
}

// checkInputPath rejects relative paths, NUL bytes and ".." components and
// returns the lexically cleaned path.
func checkInputPath(p string) (string, error) {
	if !strings.HasPrefix(p, "/") || strings.IndexByte(p, 0) >= 0 {
		return "", fmt.Errorf("%w %q", ErrInvalidPath, p)
	}
	for _, c := range strings.Split(p, "/") {
		if c == ".." {
			return "", fmt.Errorf("%w %q: contains ..", ErrInvalidPath, p)
		}
	}
	return path.Clean(p), nil
}

// normalizeRoots cleans the approved roots and drops invalid ones.
func normalizeRoots(roots []string) []string {
	out := make([]string, 0, len(roots))
	for _, r := range roots {
		if clean, err := checkInputPath(r); err == nil {
			out = append(out, clean)
		}
	}
	sort.Strings(out)
	return out
}

func underRoot(p, root string) bool {
	return root == "/" || p == root || strings.HasPrefix(p, root+"/")
}

// selectRoot returns the longest approved root that is a lexical prefix of p.
func selectRoot(p string, roots []string) (string, bool) {
	best := ""
	found := false
	for _, r := range roots {
		if underRoot(p, r) && (!found || len(r) > len(best)) {
			best, found = r, true
		}
	}
	return best, found
}

func components(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func joinComponents(comps []string) string {
	return "/" + strings.Join(comps, "/")
}

func hasMeta(component string) bool {
	return strings.ContainsAny(component, `*?[\`)
}

// checkPattern validates a glob for GlobUnderRoots.
func checkPattern(pattern string) ([]string, error) {
	clean, err := checkInputPath(pattern)
	if err != nil {
		return nil, fmt.Errorf("%w %q", ErrBadPattern, pattern)
	}
	comps := components(clean)
	wildcards := 0
	for _, c := range comps {
		if strings.Contains(c, "**") {
			return nil, fmt.Errorf("%w %q: ** is not supported", ErrBadPattern, pattern)
		}
		if hasMeta(c) {
			wildcards++
			if _, err := path.Match(c, ""); err != nil {
				return nil, fmt.Errorf("%w %q: %v", ErrBadPattern, pattern, err)
			}
		}
	}
	if wildcards > maxGlobWildcards {
		return nil, fmt.Errorf("%w %q: more than %d wildcard components", ErrBadPattern, pattern, maxGlobWildcards)
	}
	return comps, nil
}

// CheckPattern reports whether a glob is acceptable to GlobUnderRoots.
// The catalog test uses it on every declared ConfigFiles and RootOnly glob.
func CheckPattern(pattern string) error {
	_, err := checkPattern(pattern)
	return err
}

// GlobUnderRoots expands pattern component by component on held directory
// descriptors (plan section 1.4a) and returns lexical paths for the caller to
// open with OpenUnderRoots.
func GlobUnderRoots(pattern string, roots []string) (matches []string, truncated bool, reason Reason, err error) {
	res := Glob(pattern, roots)
	if res.Err != nil {
		return res.Matches, res.Truncated, res.Reason, res.Err
	}
	return res.Matches, res.Truncated, res.Reason, nil
}

// ReadFileUnderRoots opens p through OpenUnderRoots and reads at most max
// bytes, rejecting larger files with *ErrTooLarge.
func ReadFileUnderRoots(p string, roots []string, max int64) (data []byte, resolved string, reason Reason, err error) {
	return defaultWalker.readFile(p, roots, max)
}
