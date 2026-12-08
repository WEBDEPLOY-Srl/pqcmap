// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// FileAccess is the file layer of the engine. Production uses the
// handle-bound walk; tests inject a recording implementation.
type FileAccess interface {
	Open(path string, roots []string) (*os.File, string, Reason, error)
	Glob(pattern string, roots []string) GlobResult
}

type GlobWorkBudget interface {
	ReserveGlobDirectory() bool
	RemainingGlobEntries() int
	ReserveGlobEntries(count int) bool
}

type BudgetedFileAccess interface {
	GlobWithBudget(pattern string, roots []string, budget GlobWorkBudget) GlobResult
}

// WalkAccess is the production FileAccess.
type WalkAccess struct{}

func (WalkAccess) Open(p string, roots []string) (*os.File, string, Reason, error) {
	return OpenUnderRoots(p, roots)
}
func (WalkAccess) Glob(pattern string, roots []string) GlobResult { return Glob(pattern, roots) }
func (WalkAccess) GlobWithBudget(pattern string, roots []string, budget GlobWorkBudget) GlobResult {
	return GlobWithBudget(pattern, roots, budget)
}

// runLog collects unchecked entries and operator notices of one run.
type runLog struct {
	unchecked  []report.Unchecked
	notices    []string
	seenNotice map[string]bool
}

func (l *runLog) add(u report.Unchecked) { l.unchecked = append(l.unchecked, u) }

func (l *runLog) notice(format string, args ...any) {
	notice := sanitize.Remote([]byte(fmt.Sprintf(format, args...)), 512)
	if l.seenNotice == nil {
		l.seenNotice = map[string]bool{}
	}
	if l.seenNotice[notice] {
		return
	}
	l.seenNotice[notice] = true
	l.notices = append(l.notices, notice)
}

// recorder adapts FileAccess to the names and software openers: it adds the
// --allow-root directories to every root list and records every problem as
// an unchecked entry (or, at euid 0, a permission_denied notice).
type recorder struct {
	fa    FileAccess
	extra []string
	root  bool
	log   *runLog
	// source is the coverage source being read; oversize collects the
	// sources that met a file over the 1 MiB bound.
	source   catalog.CoverageSource
	oversize map[catalog.CoverageSource]bool
}

// reading sets the coverage source the following reads belong to.
func (r *recorder) reading(s catalog.CoverageSource) *recorder {
	r.source = s
	return r
}

func (r *recorder) roots(roots []string) []string {
	return append(append([]string{}, roots...), r.extra...)
}

func (r *recorder) record(p string, reason Reason, err error) {
	var perr *PathError
	detail := ""
	if errors.As(err, &perr) {
		detail = perr.Detail
	}
	switch reason {
	case ReasonNotFound:
		return
	case ReasonNone:
		if err != nil {
			r.log.notice("%s: %v", p, err)
		}
		return
	case ReasonRootRequired:
		if r.root {
			r.log.notice("%s: %s: %v", p, codes.CodePermissionDenied, err)
			return
		}
	}
	if u, ok := reason.Unchecked(); ok {
		r.log.add(NewUnchecked(report.UncheckedKindFile, p, u, detail))
	}
}

func (r *recorder) open(p string, roots []string) (*os.File, string) {
	f, resolved, reason, err := r.fa.Open(p, r.roots(roots))
	if err != nil || f == nil {
		r.record(p, reason, err)
		return nil, ""
	}
	return f, resolved
}

// Open returns the file or nil.
func (r *recorder) Open(p string, roots []string) io.ReadCloser {
	f, _ := r.open(p, roots)
	if f == nil {
		return nil
	}
	return f
}

// ReadFile reads at most 1 MiB; a larger file is a parse_error notice.
func (r *recorder) ReadFile(p string, roots []string) []byte {
	f, _ := r.open(p, roots)
	if f == nil {
		return nil
	}
	defer f.Close()
	data, err := ReadBounded(f, MaxConfigFileBytes)
	if err != nil {
		r.log.notice("%s: %s: %v", p, codes.CodeParseError, err)
		var tooLarge *ErrTooLarge
		if errors.As(err, &tooLarge) && r.source != "" {
			if r.oversize == nil {
				r.oversize = map[catalog.CoverageSource]bool{}
			}
			r.oversize[r.source] = true
		}
		return nil
	}
	return data
}

// Glob expands a pattern and records blocked directories and truncation.
func (r *recorder) Glob(pattern string, roots []string) []string {
	res := r.fa.Glob(pattern, r.roots(roots))
	if res.Err != nil {
		if res.Err.Reason == ReasonNone && errors.Is(res.Err.Err, ErrBadPattern) {
			r.log.notice("%s: %v", pattern, res.Err.Err)
		} else {
			r.record(res.Err.Component, res.Reason, res.Err)
		}
	}
	if res.Truncated {
		r.log.add(NewUnchecked(report.UncheckedKindFile, pattern, report.UncheckedTruncated, res.TruncatedDetail))
	}
	return res.Matches
}
