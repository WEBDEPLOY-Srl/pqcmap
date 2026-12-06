// SPDX-License-Identifier: Apache-2.0

//go:build linux

package discover

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
	names, notes := ProcessMap(proc)
	if len(notes) != 0 {
		t.Fatalf("notes %v", notes)
	}
	if names[111] != "sshd" || names[222] != "nginx\\u{1b}[2J" || len(names) != 2 {
		t.Fatalf("process map %v", names)
	}
	sockets, _, err := ProcSockets(proc)
	if err != nil || len(sockets) != 1 || sockets[0].NetNS != NetNSHost {
		t.Fatalf("host sockets %v err=%v", sockets, err)
	}
	other, _ := NamespaceSockets(proc)
	if len(other) != 2 || other[0].NetNS != otherNetNS || other[0].Port != 80 || other[1].Port != 8080 {
		t.Fatalf("namespace sockets %v", other)
	}
}

func TestProcReadsAreBatchedAndCapped(t *testing.T) {
	proc := filepath.Join(fixture(t), "proc")
	for pid := 1; pid <= 5; pid++ {
		writeFile(t, filepath.Join(proc, fmt.Sprint(pid), "comm"), fmt.Sprintf("p%d\n", pid), 0o444)
	}
	for fd := 0; fd < 600; fd++ {
		symlink(t, fmt.Sprintf("%s%d]", procLinkSocket, 1000+fd), filepath.Join(proc, "1", "fd", fmt.Sprint(fd)))
	}
	all, notes := ProcessMap(proc)
	if len(all) != 600 || len(notes) != 0 {
		t.Fatalf("batched read mapped %d sockets, notes %v", len(all), notes)
	}
	capped, notes := processMap(proc, maxProcPIDs, 100)
	if len(notes) != 1 || notes[0].Detail != "more than 100 descriptors in "+filepath.Join(proc, "1", "fd") || len(capped) != 100 {
		t.Fatalf("mapped %d, notes %+v", len(capped), notes)
	}
	if _, notes := processMap(proc, 3, maxFDsPerProcess); len(notes) != 1 || notes[0].Detail != "more than 3 processes in "+proc {
		t.Fatalf("pid cap notes %+v", notes)
	}
	// The first entries in directory order are kept, then sorted.
	list, truncated := pids(proc, 3)
	if !truncated || len(list) != 3 || !sort.IntsAreSorted(list) {
		t.Fatalf("pids %v truncated %v", list, truncated)
	}
}
