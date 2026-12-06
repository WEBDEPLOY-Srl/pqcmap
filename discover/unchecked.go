// SPDX-License-Identifier: Apache-2.0
package discover

import (
	"strconv"

	"github.com/WEBDEPLOY-Srl/pqgrade/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// Schema bounds for unchecked entries and inventory strings.
const (
	maxSubject   = 128
	maxDetail    = 256
	maxHint      = 128
	maxName      = 253
	maxPathBytes = 4096
	maxBanner    = 64
	// MaxUnchecked is the schema bound; the last slot holds the overflow marker.
	MaxUnchecked = 501
)

type NetNSName string
type truncatedSubject string

const (
	// NetNSHost labels sockets of the namespace pqgrade runs in.
	NetNSHost               NetNSName        = "host"
	truncatedSubjectTargets truncatedSubject = "targets"
	truncatedSubjectSockets truncatedSubject = "sockets"
	truncatedSubjectFiles   truncatedSubject = "files"
)

// NewUnchecked builds an unchecked entry with every string sanitized and
// bounded to the schema limits.
func NewUnchecked(kind report.UncheckedKind, subject string, reason report.UncheckedReason, detail string) report.Unchecked {
	return report.Unchecked{
		Kind:    kind,
		Subject: sanitize.Remote([]byte(subject), maxSubject),
		Reason:  reason,
		Detail:  sanitize.Remote([]byte(detail), maxDetail),
	}
}

// CapUnchecked keeps at most 500 entries and replaces the rest with one
// overflow marker of kind unchecked.
func CapUnchecked(entries []report.Unchecked) []report.Unchecked {
	if len(entries) <= MaxUnchecked-1 {
		return entries
	}
	omitted := len(entries) - (MaxUnchecked - 1)
	out := append([]report.Unchecked(nil), entries[:MaxUnchecked-1]...)
	return append(out, NewUnchecked(report.UncheckedKindUnchecked, string(report.UncheckedKindUnchecked), report.UncheckedTruncated, omittedDetail(omitted)))
}

func omittedDetail(n int) string {
	return "omitted " + strconv.Itoa(n)
}
