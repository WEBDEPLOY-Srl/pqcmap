// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package discover

import (
	"errors"

	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// ProcSockets is unsupported outside Linux in phase 2.
func ProcSockets(proc string) ([]RawSocket, []report.Unchecked, error) {
	return nil, nil, errors.New("listening sockets are read from /proc on Linux only")
}

func readProcNet(dir, netns string) ([]RawSocket, []report.Unchecked, error) {
	return ProcSockets(dir)
}
