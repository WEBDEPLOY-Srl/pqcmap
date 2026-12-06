// SPDX-License-Identifier: Apache-2.0
package discover

import (
	"fmt"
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

// procBatch is the directory batch size for /proc listings.
const procBatch = 256

// readDirBatched lists dir in batches of procBatch. Entries that accept
// admits are counted and passed to process until max have been processed;
// truncated reports that a further admitted entry existed. The whole
// directory is never loaded at once.
func readDirBatched(dir string, max int, accept func(name string) bool, process func(name string)) (truncated bool, err error) {
	f, err := os.Open(dir)
	if err != nil {
		return false, err
	}
	defer f.Close()
	kept := 0
	for {
		batch, err := f.ReadDir(procBatch)
		for _, e := range batch {
			if !accept(e.Name()) {
				continue
			}
			kept++
			if kept > max {
				return true, nil
			}
			process(e.Name())
		}
		if err != nil || len(batch) == 0 {
			return false, nil
		}
	}
}

func isPID(name string) bool {
	pid, err := strconv.Atoi(name)
	return err == nil && pid > 0
}

func anyEntry(string) bool { return true }

// pids lists up to max numeric entries of the proc root in ascending order;
// the first ones in directory order are kept.
func pids(proc string, max int) ([]int, bool) {
	var out []int
	truncated, err := readDirBatched(proc, max, isPID, func(name string) {
		pid, _ := strconv.Atoi(name)
		out = append(out, pid)
	})
	if err != nil {
		return nil, false
	}
	sort.Ints(out)
	return out, truncated
}

func procTruncated(subject, detail string) report.Unchecked {
	return NewUnchecked(report.UncheckedKindSocket, subject, report.UncheckedTruncated, detail)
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
func ProcessMap(proc string) (map[uint64]string, []report.Unchecked) {
	return processMap(proc, maxProcPIDs, maxFDsPerProcess)
}

func processMap(proc string, maxPIDs, maxFDs int) (map[uint64]string, []report.Unchecked) {
	out := map[uint64]string{}
	list, truncated := pids(proc, maxPIDs)
	var notes []report.Unchecked
	if truncated {
		notes = append(notes, procTruncated(proc, fmt.Sprintf("more than %d processes in %s", maxPIDs, proc)))
	}
	for _, pid := range list {
		fdDir := path.Join(proc, strconv.Itoa(pid), "fd")
		name := ""
		fdTruncated, err := readDirBatched(fdDir, maxFDs, anyEntry, func(entry string) {
			target, err := os.Readlink(path.Join(fdDir, entry))
			if err != nil {
				return
			}
			inode, ok := parseProcLink(target, procLinkSocket)
			if !ok {
				return
			}
			if _, seen := out[inode]; !seen {
				if name == "" {
					name = readComm(proc, pid)
				}
				out[inode] = name
			}
		})
		if err == nil && fdTruncated {
			notes = append(notes, procTruncated(fdDir, fmt.Sprintf("more than %d descriptors in %s", maxFDs, fdDir)))
		}
	}
	return out, notes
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
	list, truncated := pids(proc, maxProcPIDs)
	if truncated {
		unchecked = append(unchecked, procTruncated(proc, fmt.Sprintf("more than %d processes in %s", maxProcPIDs, proc)))
	}
	for _, pid := range list {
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
