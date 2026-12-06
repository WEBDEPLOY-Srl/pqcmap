// SPDX-License-Identifier: Apache-2.0

// Package discover finds what uses cryptography on the local host: listening
// sockets, the protocols they speak, the names that front them, configuration
// files and package versions. Every file outside /proc is opened through the
// handle-bound walk in paths_linux.go.
package discover

import (
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// Reason is the closed outcome of a path or discovery operation. The values
// mirror report.UncheckedReason, plus ReasonNotFound, which callers skip for
// globbed paths and report as an error for explicit paths.
type Reason string

const (
	ReasonNone                      Reason = ""
	ReasonNotFound                         = Reason(codes.CodeNotFound)
	ReasonUnknownProtocol                  = Reason(report.UncheckedUnknownProtocol)
	ReasonPlaintextOrUnknown               = Reason(report.UncheckedPlaintextOrUnknown)
	ReasonSniffInconclusive                = Reason(report.UncheckedSniffInconclusive)
	ReasonTLSNameUnknown                   = Reason(report.UncheckedTLSNameUnknown)
	ReasonUDPNotProbeable                  = Reason(report.UncheckedUDPNotProbeable)
	ReasonRootRequired                     = Reason(report.UncheckedRootRequired)
	ReasonNoTool                           = Reason(report.UncheckedNoTool)
	ReasonUnreachable                      = Reason(report.UncheckedUnreachable)
	ReasonSymlinkEscape                    = Reason(report.UncheckedSymlinkEscape)
	ReasonPathOutsideRoots                 = Reason(report.UncheckedPathOutsideRoots)
	ReasonChangedDuringWalk                = Reason(report.UncheckedChangedDuringWalk)
	ReasonNotRegularFile                   = Reason(report.UncheckedNotRegularFile)
	ReasonForeignKeyring                   = Reason(report.UncheckedForeignKeyring)
	ReasonTruncated                        = Reason(report.UncheckedTruncated)
	ReasonUnsupportedPackageManager        = Reason(report.UncheckedUnsupportedPackageManager)
	ReasonUnsupportedPlatform              = Reason(report.UncheckedUnsupportedPlatform)
)

// Unchecked maps a reason to the report's unchecked reason. ReasonNone and
// ReasonNotFound have no unchecked form.
func (r Reason) Unchecked() (report.UncheckedReason, bool) {
	switch r {
	case ReasonNone, ReasonNotFound:
		return "", false
	}
	reason, err := report.ParseUncheckedReason(string(r))
	if err != nil {
		return "", false
	}
	return reason, true
}

// RootRequiredHint ends every root_required detail.
const RootRequiredHint = "rerun with sudo"
