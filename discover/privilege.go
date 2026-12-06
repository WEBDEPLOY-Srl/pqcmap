// SPDX-License-Identifier: Apache-2.0
package discover

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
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

// dirReader is a directory opened for batched listing.
type dirReader interface {
	ReadDir(n int) ([]fs.DirEntry, error)
	Close() error
}

// procDirs opens /proc directories; tests inject readers that record the
// batch sizes or fail mid-listing.
type procDirs struct {
	open func(dir string) (dirReader, error)
}

func openProcDir(dir string) (dirReader, error) {
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	return f, nil
}

var systemProcDirs = procDirs{open: openProcDir}

// listingError is a directory listing that failed part-way, as opposed to a
// directory that could not be opened at all.
type listingError struct {
	dir string
	err error
}

func (e *listingError) Error() string { return "listing " + e.dir + ": " + e.err.Error() }
func (e *listingError) Unwrap() error { return e.err }

// readDirBatched lists dir in batches of procBatch. Entries that accept
// admits are counted and passed to process until max have been processed;
// truncated reports that a further admitted entry existed. The whole
// directory is never loaded at once. A listing error other than the end of
// the directory is returned, so an incomplete listing is never mistaken for
// a complete one.
func (pd procDirs) readDirBatched(dir string, max int, accept func(name string) bool, process func(name string)) (truncated bool, err error) {
	d, err := pd.open(dir)
	if err != nil {
		return false, err
	}
	defer d.Close()
	kept := 0
	for {
		batch, err := d.ReadDir(procBatch)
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
		if err == io.EOF {
			return false, nil
		}
		if err != nil {
			return false, &listingError{dir: dir, err: err}
		}
		if len(batch) == 0 {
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
// the first ones in directory order are kept. On a listing error the PIDs
// read so far are returned with the error.
func (pd procDirs) pids(proc string, max int) ([]int, bool, error) {
	var out []int
	truncated, err := pd.readDirBatched(proc, max, isPID, func(name string) {
		pid, _ := strconv.Atoi(name)
		out = append(out, pid)
	})
	sort.Ints(out)
	return out, truncated, err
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
// them, from /proc/<pid>/fd links. Only meaningful at euid 0. A non-nil error
// means the map is incomplete: a listing failed part-way.
func ProcessMap(proc string) (map[uint64]string, []report.Unchecked, error) {
	return systemProcDirs.processMap(proc, maxProcPIDs, maxFDsPerProcess)
}

func (pd procDirs) processMap(proc string, maxPIDs, maxFDs int) (map[uint64]string, []report.Unchecked, error) {
	out := map[uint64]string{}
	list, truncated, listErr := pd.pids(proc, maxPIDs)
	var notes []report.Unchecked
	if truncated {
		notes = append(notes, procTruncated(proc, fmt.Sprintf("more than %d processes in %s", maxPIDs, proc)))
	}
	var fdErr error
	for _, pid := range list {
		fdDir := path.Join(proc, strconv.Itoa(pid), "fd")
		name := ""
		fdTruncated, err := pd.readDirBatched(fdDir, maxFDs, anyEntry, func(entry string) {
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
		// An fd directory that does not open belongs to a process that exited
		// or is not readable; only a listing that failed part-way is incomplete.
		var partial *listingError
		if errors.As(err, &partial) && fdErr == nil {
			fdErr = err
		}
		if fdTruncated {
			notes = append(notes, procTruncated(fdDir, fmt.Sprintf("more than %d descriptors in %s", maxFDs, fdDir)))
		}
	}
	return out, notes, errors.Join(listErr, fdErr)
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
func NamespaceSockets(proc string) ([]RawSocket, []report.Unchecked, error) {
	return systemProcDirs.namespaceSockets(proc)
}

func (pd procDirs) namespaceSockets(proc string) ([]RawSocket, []report.Unchecked, error) {
	host, ok := netnsInode(proc, "self")
	if !ok {
		return nil, nil, nil
	}
	seen := map[uint64]bool{host: true}
	var sockets []RawSocket
	var unchecked []report.Unchecked
	list, truncated, listErr := pd.pids(proc, maxProcPIDs)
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
	return sockets, unchecked, listErr
}
