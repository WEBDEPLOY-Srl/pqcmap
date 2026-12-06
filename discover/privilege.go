// SPDX-License-Identifier: Apache-2.0
package discover

import (
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// Privilege reports the effective uid and the proc filesystem to read. The
// tier is the effective uid and nothing else (decision 7); tests inject a
// fake euid 0 over fixture /proc trees.
type Privilege interface {
	EUID() int
	ProcRoot() string
}

// SystemPrivilege is the production Privilege.
type SystemPrivilege struct{}

func (SystemPrivilege) EUID() int        { return os.Geteuid() }
func (SystemPrivilege) ProcRoot() string { return "/proc" }

// Tier maps the effective uid to the report privilege.
func Tier(p Privilege) report.Privilege {
	if p.EUID() == 0 {
		return report.PrivilegeRoot
	}
	return report.PrivilegeDefault
}

const (
	maxProcPIDs      = 65536
	maxFDsPerProcess = 65536
	maxCommBytes     = 64
	maxProcessName   = 128
)

// procLink is the prefix of a /proc symlink that names a kernel object.
type procLink string

const (
	procLinkSocket procLink = "socket:["
	procLinkNet    procLink = "net:["
)

// parseProcLink extracts the inode from "socket:[123]" or "net:[123]".
func parseProcLink(target string, kind procLink) (uint64, bool) {
	rest, ok := strings.CutPrefix(target, string(kind))
	if !ok || !strings.HasSuffix(rest, "]") {
		return 0, false
	}
	inode, err := strconv.ParseUint(strings.TrimSuffix(rest, "]"), 10, 64)
	return inode, err == nil
}

// pids lists the numeric entries of the proc root in ascending order.
func pids(proc string) []int {
	entries, err := os.ReadDir(proc)
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			out = append(out, pid)
			if len(out) >= maxProcPIDs {
				break
			}
		}
	}
	sort.Ints(out)
	return out
}

func readComm(proc string, pid int) string {
	f, err := os.Open(path.Join(proc, strconv.Itoa(pid), "comm"))
	if err != nil {
		return ""
	}
	defer f.Close()
	buf, _ := io.ReadAll(io.LimitReader(f, maxCommBytes))
	return sanitize.Remote([]byte(strings.TrimRight(string(buf), "\n")), maxProcessName)
}

// ProcessMap maps socket inodes to the name of the first process holding
// them, from /proc/<pid>/fd links. Only meaningful at euid 0.
func ProcessMap(proc string) map[uint64]string {
	out := map[uint64]string{}
	for _, pid := range pids(proc) {
		fdDir := path.Join(proc, strconv.Itoa(pid), "fd")
		entries, err := os.ReadDir(fdDir)
		if err != nil {
			continue
		}
		name := ""
		for i, e := range entries {
			if i >= maxFDsPerProcess {
				break
			}
			target, err := os.Readlink(path.Join(fdDir, e.Name()))
			if err != nil {
				continue
			}
			inode, ok := parseProcLink(target, procLinkSocket)
			if !ok {
				continue
			}
			if _, seen := out[inode]; seen {
				continue
			}
			if name == "" {
				name = readComm(proc, pid)
			}
			out[inode] = name
		}
	}
	return out
}

func netnsInode(proc, entry string) (uint64, bool) {
	target, err := os.Readlink(path.Join(proc, entry, "ns", "net"))
	if err != nil {
		return 0, false
	}
	return parseProcLink(target, procLinkNet)
}

// NamespaceSockets enumerates the network namespaces other than the one the
// tool runs in (distinct /proc/<pid>/ns/net inodes) and reads each one's
// listening sockets through the first process found in it. Only meaningful
// at euid 0.
func NamespaceSockets(proc string) ([]RawSocket, []report.Unchecked) {
	host, ok := netnsInode(proc, "self")
	if !ok {
		return nil, nil
	}
	seen := map[uint64]bool{host: true}
	var sockets []RawSocket
	var unchecked []report.Unchecked
	for _, pid := range pids(proc) {
		inode, ok := netnsInode(proc, strconv.Itoa(pid))
		if !ok || seen[inode] {
			continue
		}
		seen[inode] = true
		got, notes, err := readProcNet(path.Join(proc, strconv.Itoa(pid), "net"), strconv.FormatUint(inode, 10))
		if err != nil {
			continue
		}
		sockets = append(sockets, got...)
		unchecked = append(unchecked, notes...)
	}
	return sockets, unchecked
}
