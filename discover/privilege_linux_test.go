// SPDX-License-Identifier: Apache-2.0

//go:build linux

package discover

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

type fakePrivilege struct {
	euid int
	proc string
}

func (f fakePrivilege) EUID() int        { return f.euid }
func (f fakePrivilege) ProcRoot() string { return f.proc }

const (
	hostNetNS  = "4026531840"
	otherNetNS = "4026532999"
)

// procFixture builds a /proc tree: the host namespace with the given tcp
// table, pid 1 (sshd) holding socket 111 in the host namespace, and pid 42
// (nginx) in another namespace with its own tcp table holding socket 222.
func procFixture(t *testing.T, hostTCP, otherTCP string) string {
	t.Helper()
	proc := filepath.Join(fixture(t), "proc")
	writeFile(t, filepath.Join(proc, "net/tcp"), hostTCP, 0o444)
	writeFile(t, filepath.Join(proc, "net/udp"), procHeader, 0o444)
	symlink(t, string(procLinkNet)+hostNetNS+"]", filepath.Join(proc, "self/ns/net"))
	symlink(t, string(procLinkNet)+hostNetNS+"]", filepath.Join(proc, "1/ns/net"))
	symlink(t, string(procLinkSocket)+"111]", filepath.Join(proc, "1/fd/3"))
	symlink(t, "/dev/null", filepath.Join(proc, "1/fd/0"))
	writeFile(t, filepath.Join(proc, "1/comm"), "sshd\n", 0o444)
	symlink(t, string(procLinkNet)+otherNetNS+"]", filepath.Join(proc, "42/ns/net"))
	symlink(t, string(procLinkSocket)+"222]", filepath.Join(proc, "42/fd/5"))
	writeFile(t, filepath.Join(proc, "42/comm"), "nginx\x1b[2J\n", 0o444)
	writeFile(t, filepath.Join(proc, "42/net/tcp"), otherTCP, 0o444)
	symlink(t, string(procLinkNet)+otherNetNS+"]", filepath.Join(proc, "43/ns/net"))
	if err := os.MkdirAll(filepath.Join(proc, "not-a-pid"), 0o755); err != nil {
		t.Fatal(err)
	}
	return proc
}

func TestTierIsEffectiveUID(t *testing.T) {
	if Tier(fakePrivilege{euid: 1000}) != report.PrivilegeDefault || Tier(fakePrivilege{euid: 0}) != report.PrivilegeRoot {
		t.Fatal("tier does not follow the effective uid")
	}
	want := report.PrivilegeDefault
	if os.Geteuid() == 0 {
		want = report.PrivilegeRoot
	}
	if Tier(SystemPrivilege{}) != want {
		t.Fatal("system tier does not follow os.Geteuid")
	}
}

func TestProcessMapAndNamespacesFromFixture(t *testing.T) {
	skipBigEndian(t)
	proc := procFixture(t, procHeader+procLine(0, "00000000:0016", string(procStateTCPListen), 0, 111), procHeader+procLine(0, "020011AC:0050", string(procStateTCPListen), 0, 222)+procLine(1, "0100007F:1F90", string(procStateTCPListen), 0, 223))
	names, notes, err := ProcessMap(proc)
	if len(notes) != 0 || err != nil {
		t.Fatalf("notes %v err %v", notes, err)
	}
	if names[111] != "sshd" || names[222] != "nginx\\u{1b}[2J" || len(names) != 2 {
		t.Fatalf("process map %v", names)
	}
	sockets, _, err := ProcSockets(proc)
	if err != nil || len(sockets) != 1 || sockets[0].NetNS != string(NetNSHost) {
		t.Fatalf("host sockets %v err=%v", sockets, err)
	}
	other, _, nsErr := NamespaceSockets(proc)
	if nsErr != nil || len(other) != 2 || other[0].NetNS != otherNetNS || other[0].Port != 80 || other[1].Port != 8080 {
		t.Fatalf("namespace sockets %v", other)
	}
}

// recordingDirs opens real directories and records every ReadDir batch size.
type recordingDirs struct {
	mu    sync.Mutex
	calls map[string][]int
}

type recordingReader struct {
	*os.File
	dirs *recordingDirs
	dir  string
}

func (r recordingReader) ReadDir(n int) ([]fs.DirEntry, error) {
	r.dirs.mu.Lock()
	r.dirs.calls[r.dir] = append(r.dirs.calls[r.dir], n)
	r.dirs.mu.Unlock()
	return r.File.ReadDir(n)
}

func (d *recordingDirs) procDirs() procDirs {
	return procDirs{open: func(dir string) (dirReader, error) {
		f, err := os.Open(dir)
		if err != nil {
			return nil, err
		}
		return recordingReader{File: f, dirs: d, dir: dir}, nil
	}}
}

func TestProcReadsAreBatchedAndCapped(t *testing.T) {
	proc := filepath.Join(fixture(t), "proc")
	for pid := 1; pid <= 5; pid++ {
		writeFile(t, filepath.Join(proc, fmt.Sprint(pid), "comm"), fmt.Sprintf("p%d\n", pid), 0o444)
	}
	for fd := 0; fd < 600; fd++ {
		symlink(t, fmt.Sprintf("%s%d]", procLinkSocket, 1000+fd), filepath.Join(proc, "1", "fd", fmt.Sprint(fd)))
	}
	rec := &recordingDirs{calls: map[string][]int{}}
	all, notes, err := rec.procDirs().processMap(proc, maxProcPIDs, maxFDsPerProcess)
	if len(all) != 600 || len(notes) != 0 || err != nil {
		t.Fatalf("batched read mapped %d sockets, notes %v, err %v", len(all), notes, err)
	}
	fdCalls := rec.calls[filepath.Join(proc, "1", "fd")]
	if len(fdCalls) < 3 || len(rec.calls[proc]) == 0 {
		t.Fatalf("ReadDir calls: fd=%v proc=%v", fdCalls, rec.calls[proc])
	}
	for dir, calls := range rec.calls {
		for _, n := range calls {
			if n != procBatch {
				t.Fatalf("%s: ReadDir(%d); want ReadDir(%d)", dir, n, procBatch)
			}
		}
	}
	capped, notes, _ := systemProcDirs.processMap(proc, maxProcPIDs, 100)
	if len(notes) != 1 || notes[0].Detail != "more than 100 descriptors in "+filepath.Join(proc, "1", "fd") || len(capped) != 100 {
		t.Fatalf("mapped %d, notes %+v", len(capped), notes)
	}
	if _, notes, _ := systemProcDirs.processMap(proc, 3, maxFDsPerProcess); len(notes) != 1 || notes[0].Detail != "more than 3 processes in "+proc {
		t.Fatalf("pid cap notes %+v", notes)
	}
	// The first entries in directory order are kept, then sorted.
	list, truncated, err := systemProcDirs.pids(proc, 3)
	if !truncated || err != nil || len(list) != 3 || !sort.IntsAreSorted(list) {
		t.Fatalf("pids %v truncated %v err %v", list, truncated, err)
	}
}

// failingReader returns one batch of entries and then a listing error.
type failingReader struct {
	entries []fs.DirEntry
	done    bool
}

func (r *failingReader) ReadDir(n int) ([]fs.DirEntry, error) {
	if r.done {
		return nil, syscall.EIO
	}
	r.done = true
	return r.entries, nil
}

func (r *failingReader) Close() error { return nil }

type namedEntry string

func (e namedEntry) Name() string               { return string(e) }
func (e namedEntry) IsDir() bool                { return true }
func (e namedEntry) Type() fs.FileMode          { return fs.ModeDir }
func (e namedEntry) Info() (fs.FileInfo, error) { return nil, fs.ErrNotExist }

func TestProcListingErrorIsReportedNotTreatedAsEnd(t *testing.T) {
	proc := filepath.Join(fixture(t), "proc")
	writeFile(t, filepath.Join(proc, "1", "comm"), "init\n", 0o444)
	symlink(t, string(procLinkSocket)+"111]", filepath.Join(proc, "1", "fd", "3"))
	failing := procDirs{open: func(dir string) (dirReader, error) {
		if dir == proc {
			return &failingReader{entries: []fs.DirEntry{namedEntry("1")}}, nil
		}
		return openProcDir(dir)
	}}
	list, truncated, err := failing.pids(proc, maxProcPIDs)
	var partial *listingError
	if !errors.As(err, &partial) || !errors.Is(err, syscall.EIO) || truncated || fmt.Sprint(list) != "[1]" {
		t.Fatalf("pids %v truncated %v err %v", list, truncated, err)
	}
	names, _, err := failing.processMap(proc, maxProcPIDs, maxFDsPerProcess)
	if err == nil || names[111] != "init" {
		t.Fatalf("process map %v err %v; want the partial map and an error", names, err)
	}
	fdFailing := procDirs{open: func(dir string) (dirReader, error) {
		if dir == filepath.Join(proc, "1", "fd") {
			return &failingReader{entries: []fs.DirEntry{namedEntry("3")}}, nil
		}
		return openProcDir(dir)
	}}
	if _, _, err := fdFailing.processMap(proc, maxProcPIDs, maxFDsPerProcess); !errors.Is(err, syscall.EIO) {
		t.Fatalf("fd listing error lost: %v", err)
	}
	gone := procDirs{open: func(dir string) (dirReader, error) {
		if dir == filepath.Join(proc, "1", "fd") {
			return nil, fs.ErrNotExist
		}
		return openProcDir(dir)
	}}
	if _, _, err := gone.processMap(proc, maxProcPIDs, maxFDsPerProcess); err != nil {
		t.Fatalf("an exited process is not an incomplete listing: %v", err)
	}
	ns := procDirs{open: func(dir string) (dirReader, error) {
		if dir == proc {
			return &failingReader{entries: []fs.DirEntry{namedEntry("1")}}, nil
		}
		return openProcDir(dir)
	}}
	symlink(t, string(procLinkNet)+hostNetNS+"]", filepath.Join(proc, "self", "ns", "net"))
	if _, _, err := ns.namespaceSockets(proc); !errors.Is(err, syscall.EIO) {
		t.Fatalf("namespace enumeration error lost: %v", err)
	}
}
