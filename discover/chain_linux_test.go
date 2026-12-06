// SPDX-License-Identifier: Apache-2.0

//go:build linux

package discover

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// statOf returns mode and owner of p by name, for comparison only.
func statOf(t *testing.T, p string) (uint32, uint32) {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Lstat(p, &st); err != nil {
		t.Fatal(err)
	}
	return st.Mode, st.Uid
}

func TestOpenDirChainReportsEveryComponent(t *testing.T) {
	base := fixture(t)
	home := filepath.Join(base, "home", "alice", ".gnupg")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(base, "home"), 0o751); err != nil {
		t.Fatal(err)
	}
	d, chain, reason, err := OpenDirChainUnderRoots(home, []string{home})
	if err != nil || reason != ReasonNone {
		t.Fatalf("reason %s err %v", reason, err)
	}
	defer d.Close()
	var want []string
	for p := home; ; p = filepath.Dir(p) {
		want = append([]string{p}, want...)
		if p == "/" {
			break
		}
	}
	var got []string
	for _, c := range chain {
		got = append(got, c.Path)
		mode, uid := statOf(t, c.Path)
		if c.Mode != mode || c.Uid != uid {
			t.Errorf("%s: chain mode %o uid %d, stat mode %o uid %d", c.Path, c.Mode, c.Uid, mode, uid)
		}
	}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("chain %v\nwant %v", got, want)
	}
	if last := chain[len(chain)-1]; last.Mode&0o777 != 0o700 || last.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		t.Fatalf("last %+v", last)
	}
}

func TestOpenChainFollowsInRootLinksAndFiles(t *testing.T) {
	base := fixture(t)
	writeFile(t, filepath.Join(base, "real", "keys", "pubring.kbx"), "", 0o600)
	if err := os.Symlink(filepath.Join(base, "real"), filepath.Join(base, "link")); err != nil {
		t.Fatal(err)
	}
	d, chain, _, err := OpenDirChainUnderRoots(filepath.Join(base, "link", "keys"), []string{base})
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	var paths []string
	for _, c := range chain {
		paths = append(paths, c.Path)
	}
	joined := strings.Join(paths, "|")
	if !strings.Contains(joined, filepath.Join(base, "real")) || chain[len(chain)-1].Path != filepath.Join(base, "real", "keys") {
		t.Fatalf("chain %v", paths)
	}
	f, fchain, _, err := OpenFileChainUnderRoots(filepath.Join(base, "real", "keys", "pubring.kbx"), []string{base})
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	last := fchain[len(fchain)-1]
	if last.Path != filepath.Join(base, "real", "keys", "pubring.kbx") || last.Mode&syscall.S_IFMT != syscall.S_IFREG || last.Uid != uint32(os.Geteuid()) {
		t.Fatalf("file chain last %+v", last)
	}
	if _, _, reason, err := OpenFileChainUnderRoots(filepath.Join(base, "real", "keys"), []string{base}); err == nil || reason != ReasonNotRegularFile {
		t.Fatalf("directory as file: reason %s err %v", reason, err)
	}
}
