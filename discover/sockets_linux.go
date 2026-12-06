// SPDX-License-Identifier: Apache-2.0

//go:build linux

package discover

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"

	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// procTable names one /proc/net table.
type procTable struct {
	file  string
	proto report.SocketProto
	ipv6  bool
}

// The table files are named after the protocol, with a "6" suffix for IPv6.
var procTables = []procTable{
	{string(report.SocketTCP), report.SocketTCP, false},
	{string(report.SocketTCP) + "6", report.SocketTCP, true},
	{string(report.SocketUDP), report.SocketUDP, false},
	{string(report.SocketUDP) + "6", report.SocketUDP, true},
}

// readProcNet reads the four tables below dir (for example /proc/net or
// /proc/<pid>/net). /proc is world-readable and is never an approved root;
// it is read directly as a listed policy exception.
func readProcNet(dir, netns string) ([]RawSocket, []report.Unchecked, error) {
	var sockets []RawSocket
	var unchecked []report.Unchecked
	read := 0
	for _, table := range procTables {
		p := path.Join(dir, table.file)
		f, err := os.Open(p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return sockets, unchecked, err
		}
		got, truncated, err := ProcNetTable(f, table.proto, table.ipv6)
		_ = f.Close()
		if err != nil {
			return sockets, unchecked, fmt.Errorf("%s: %w", p, err)
		}
		read++
		for i := range got {
			got[i].NetNS = netns
		}
		sockets = append(sockets, got...)
		if truncated {
			unchecked = append(unchecked, NewUnchecked(report.UncheckedKindSocket, p, report.UncheckedTruncated, fmt.Sprintf("more than %d lines in %s", maxProcLines, p)))
		}
	}
	if read == 0 {
		return nil, unchecked, fmt.Errorf("%s: %w", dir, fs.ErrNotExist)
	}
	return sockets, unchecked, nil
}

// ProcSockets lists the listening sockets of the host network namespace.
func ProcSockets(proc string) ([]RawSocket, []report.Unchecked, error) {
	return readProcNet(path.Join(proc, "net"), string(NetNSHost))
}
