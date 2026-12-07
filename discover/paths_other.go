// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package discover

import (
	"errors"
	"os"
)

var errUnsupportedPlatform = errors.New("local file discovery is supported on Linux only")

// OpenUnderRoots is unsupported outside Linux in phase 2.
func OpenUnderRoots(p string, roots []string) (*os.File, string, Reason, error) {
	return nil, "", ReasonUnsupportedPlatform, &PathError{Path: p, Component: p, Reason: ReasonUnsupportedPlatform, Err: errUnsupportedPlatform}
}

// OpenDirUnderRoots is unsupported outside Linux in phase 2.
func OpenDirUnderRoots(p string, roots []string) (*os.File, DirStat, Reason, error) {
	return nil, DirStat{}, ReasonUnsupportedPlatform, &PathError{Path: p, Component: p, Reason: ReasonUnsupportedPlatform, Err: errUnsupportedPlatform}
}

// OpenDirChainUnderRoots is unsupported outside Linux in phase 2.
func OpenDirChainUnderRoots(p string, roots []string) (*os.File, []ChainStat, Reason, error) {
	return nil, nil, ReasonUnsupportedPlatform, &PathError{Path: p, Component: p, Reason: ReasonUnsupportedPlatform, Err: errUnsupportedPlatform}
}

// OpenFileChainUnderRoots is unsupported outside Linux in phase 2.
func OpenFileChainUnderRoots(p string, roots []string) (*os.File, []ChainStat, Reason, error) {
	return nil, nil, ReasonUnsupportedPlatform, &PathError{Path: p, Component: p, Reason: ReasonUnsupportedPlatform, Err: errUnsupportedPlatform}
}

// Glob is unsupported outside Linux in phase 2.
func Glob(pattern string, roots []string) GlobResult {
	return GlobResult{Reason: ReasonUnsupportedPlatform, Err: &PathError{Path: pattern, Component: pattern, Reason: ReasonUnsupportedPlatform, Err: errUnsupportedPlatform}}
}

func GlobWithBudget(pattern string, roots []string, _ GlobWorkBudget) GlobResult {
	return Glob(pattern, roots)
}

// ValidateOperatorRoot is unsupported outside Linux in phase 2.
func ValidateOperatorRoot(dir string) (string, error) {
	return "", &PathError{Path: dir, Component: dir, Reason: ReasonUnsupportedPlatform, Err: errUnsupportedPlatform}
}

type walker struct{}

var defaultWalker = &walker{}

func (w *walker) readFile(p string, roots []string, max int64) ([]byte, string, Reason, error) {
	return nil, "", ReasonUnsupportedPlatform, &PathError{Path: p, Component: p, Reason: ReasonUnsupportedPlatform, Err: errUnsupportedPlatform}
}
