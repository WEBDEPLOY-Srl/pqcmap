// SPDX-License-Identifier: Apache-2.0

//go:build linux

package discover

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

const sslPathComponent = string(catalog.TLSServiceTunnelSSL)

type pathGlobWildcard string

const testPathGlobWildcard pathGlobWildcard = "*"

// fixture returns a temporary directory with every symlink in its own path
// resolved, so that the walk sees a symlink-free chain above the fixture.
func fixture(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func writeFile(t *testing.T, p, content string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
}

func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func mkfifo(t *testing.T, p string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Fatal(err)
	}
}

// within fails the test when fn does not return in one second; a hang is the
// failure mode for every special-file case.
func within(t *testing.T, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("walk did not return within 1s")
	}
}

func readAll(t *testing.T, w *walker, p string, roots []string) (string, Reason, error) {
	t.Helper()
	data, _, reason, err := w.readFile(p, roots, MaxConfigFileBytes)
	return string(data), reason, err
}

func wantReason(t *testing.T, gotReason Reason, err error, want Reason) *PathError {
	t.Helper()
	if gotReason != want {
		t.Fatalf("reason=%q err=%v; want %q", gotReason, err, want)
	}
	var perr *PathError
	if want != ReasonNone && !errors.As(err, &perr) {
		t.Fatalf("error %T %v is not a *PathError", err, err)
	}
	return perr
}

func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("permission cases need an unprivileged test user")
	}
}

func TestLetsEncryptRelativeLinkInsideRootIsFollowed(t *testing.T) {
	base := fixture(t)
	le := filepath.Join(base, "etc/letsencrypt")
	writeFile(t, filepath.Join(le, "archive", "example.org", "cert1.pem"), "archived certificate", 0o644)
	symlink(t, "../../archive/example.org/cert1.pem", filepath.Join(le, "live", "example.org", "cert.pem"))
	got, reason, err := readAll(t, defaultWalker, filepath.Join(le, "live", "example.org", "cert.pem"), []string{le})
	if err != nil || reason != ReasonNone || got != "archived certificate" {
		t.Fatalf("content=%q reason=%q err=%v", got, reason, err)
	}
}

func TestAbsoluteInRootLinkIsFollowedThroughReentry(t *testing.T) {
	base := fixture(t)
	nginx := filepath.Join(base, "etc/nginx")
	writeFile(t, filepath.Join(nginx, "sites-available", "x"), "server_name example.org;", 0o644)
	symlink(t, filepath.Join(nginx, "sites-available", "x"), filepath.Join(nginx, "sites-enabled", "x"))
	f, resolved, reason, err := OpenUnderRoots(filepath.Join(nginx, "sites-enabled", "x"), []string{nginx})
	if err != nil || reason != ReasonNone {
		t.Fatalf("reason=%q err=%v", reason, err)
	}
	defer f.Close()
	data, _ := io.ReadAll(f)
	if string(data) != "server_name example.org;" || resolved != filepath.Join(nginx, "sites-available", "x") {
		t.Fatalf("content=%q resolved=%q", data, resolved)
	}
}

func TestSymlinksLeavingRootsAreRejected(t *testing.T) {
	base := fixture(t)
	le := filepath.Join(base, "etc/letsencrypt")
	ssh := filepath.Join(base, "etc/ssh")
	writeFile(t, filepath.Join(base, "root/conf.d", "x.conf"), "outside", 0o644)
	symlink(t, "/root/secret", filepath.Join(le, "live", "a", "cert.pem"))
	symlink(t, "/proc/self/environ", filepath.Join(le, "live", "b", "cert.pem"))
	symlink(t, filepath.Join(base, "root/conf.d"), filepath.Join(ssh, "conf.d"))
	symlink(t, "../../../root/x", filepath.Join(le, "live", "c", "cert.pem"))
	for _, tc := range []struct{ path, root string }{
		{filepath.Join(le, "live", "a", "cert.pem"), le},
		{filepath.Join(le, "live", "b", "cert.pem"), le},
		{filepath.Join(ssh, "conf.d", "x.conf"), ssh},
		{filepath.Join(le, "live", "c", "cert.pem"), le},
	} {
		t.Run(filepath.Base(filepath.Dir(tc.path)), func(t *testing.T) {
			f, _, reason, err := OpenUnderRoots(tc.path, []string{tc.root})
			if f != nil {
				f.Close()
			}
			perr := wantReason(t, reason, err, ReasonSymlinkEscape)
			if strings.Contains(perr.Detail, "outside\n") {
				t.Fatalf("detail leaked content: %q", perr.Detail)
			}
		})
	}
}

func TestLinkChainLimit(t *testing.T) {
	base := fixture(t)
	root := filepath.Join(base, "etc", sslPathComponent)
	writeFile(t, filepath.Join(root, "final.pem"), "end of chain", 0o644)
	link := func(n int) string { return filepath.Join(root, fmt.Sprintf("l%d", n)) }
	symlink(t, filepath.Join(root, "final.pem"), link(1))
	for i := 2; i <= 9; i++ {
		symlink(t, link(i-1), link(i))
	}
	got, reason, err := readAll(t, defaultWalker, link(8), []string{root})
	if err != nil || got != "end of chain" {
		t.Fatalf("8 links: content=%q reason=%q err=%v", got, reason, err)
	}
	_, reason, err = readAll(t, defaultWalker, link(9), []string{root})
	perr := wantReason(t, reason, err, ReasonSymlinkEscape)
	if perr.Detail != "too many links" {
		t.Fatalf("detail=%q", perr.Detail)
	}
}

func TestAllowRootAdmitsPathOutsideDefaultSet(t *testing.T) {
	base := fixture(t)
	writeFile(t, filepath.Join(base, "srv", "certs", "site.pem"), "srv certificate", 0o644)
	p := filepath.Join(base, "srv", "certs", "site.pem")
	_, reason, err := readAll(t, defaultWalker, p, []string{filepath.Join(base, "etc", sslPathComponent)})
	wantReason(t, reason, err, ReasonPathOutsideRoots)
	got, reason, err := readAll(t, defaultWalker, p, []string{filepath.Join(base, "etc", sslPathComponent), filepath.Join(base, "srv")})
	if err != nil || got != "srv certificate" {
		t.Fatalf("content=%q reason=%q err=%v", got, reason, err)
	}
}

func TestSpecialFilesNeverBlockOrOpen(t *testing.T) {
	base := fixture(t)
	mkfifo(t, filepath.Join(base, "a", "fifo"))
	mkfifo(t, filepath.Join(base, "etc/ssh", "fifo"))
	mkfifo(t, filepath.Join(base, "etc/ssh", "sshd_config"))
	mkfifo(t, filepath.Join(base, "home", "gnupg-fifo"))
	cases := []struct {
		name  string
		path  string
		roots []string
		dir   bool
	}{
		{"ancestor component", filepath.Join(base, "a", "fifo", "etc/ssh", "sshd_config"), []string{filepath.Join(base, "a", "fifo", "etc/ssh")}, false},
		{"directory under root", filepath.Join(base, "etc/ssh", "fifo", "x.conf"), []string{filepath.Join(base, "etc/ssh")}, false},
		{"final file", filepath.Join(base, "etc/ssh", "sshd_config"), []string{filepath.Join(base, "etc/ssh")}, false},
		{"gnupg home", filepath.Join(base, "home", "gnupg-fifo"), []string{filepath.Join(base, "home", "gnupg-fifo")}, true},
		{"character device", "/dev/null", []string{"/dev"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			within(t, func() {
				var reason Reason
				var err error
				if tc.dir {
					var d *os.File
					d, _, reason, err = OpenDirUnderRoots(tc.path, tc.roots)
					if d != nil {
						d.Close()
					}
				} else {
					var f *os.File
					f, _, reason, err = OpenUnderRoots(tc.path, tc.roots)
					if f != nil {
						f.Close()
					}
				}
				if reason != ReasonNotRegularFile {
					t.Errorf("reason=%q err=%v; want not_regular_file", reason, err)
				}
			})
		})
	}
	t.Run("allow-root fifo", func(t *testing.T) {
		within(t, func() {
			_, err := ValidateOperatorRoot(filepath.Join(base, "home", "gnupg-fifo"))
			var perr *PathError
			if !errors.As(err, &perr) || perr.Reason != ReasonNotRegularFile {
				t.Errorf("err=%v; want not_regular_file", err)
			}
		})
	})
}

func TestRenameSwapReadsOriginalThroughHeldDescriptor(t *testing.T) {
	for _, restore := range []bool{true, false} {
		t.Run(fmt.Sprintf("restore=%v", restore), func(t *testing.T) {
			base := fixture(t)
			le := filepath.Join(base, "etc/letsencrypt")
			live := filepath.Join(le, "live")
			writeFile(t, filepath.Join(live, "site", "cert.pem"), "original", 0o644)
			swapped := false
			w := &walker{hook: func(s walkStep) {
				if s.phase == phaseFirst && s.kind == stepOpened && s.lexical == live && !swapped {
					swapped = true
					if err := os.Rename(live, live+"-old"); err != nil {
						t.Error(err)
					}
					writeFile(t, filepath.Join(live, "site", "cert.pem"), "impostor", 0o644)
				}
				if restore && s.phase == phaseFirst && s.kind == stepFinalOpened {
					if err := os.Rename(live, live+"-impostor"); err != nil {
						t.Error(err)
					}
					if err := os.Rename(live+"-old", live); err != nil {
						t.Error(err)
					}
				}
			}}
			var read bytes.Buffer
			w.wrapReader = func(r io.Reader) io.Reader { return io.TeeReader(r, &read) }
			got, reason, err := readAll(t, w, filepath.Join(live, "site", "cert.pem"), []string{le})
			if !swapped {
				t.Fatal("hook did not run")
			}
			if strings.Contains(read.String(), "impostor") {
				t.Fatalf("read the swapped-in file")
			}
			if restore {
				if err != nil || got != "original" {
					t.Fatalf("content=%q reason=%q err=%v", got, reason, err)
				}
				return
			}
			wantReason(t, reason, err, ReasonChangedDuringWalk)
			if read.Len() != 0 {
				t.Fatalf("read %d bytes before the re-walk failed", read.Len())
			}
		})
	}
}

func TestSymlinkSwapAfterReadlinkNeverLeavesRoots(t *testing.T) {
	base := fixture(t)
	nginx := filepath.Join(base, "etc/nginx")
	writeFile(t, filepath.Join(nginx, "sites-available", "x"), "good", 0o644)
	writeFile(t, filepath.Join(base, "outside", "x"), "secret", 0o644)
	link := filepath.Join(nginx, "sites-enabled", "x")
	symlink(t, filepath.Join(nginx, "sites-available", "x"), link)
	swapped := false
	w := &walker{hook: func(s walkStep) {
		if s.phase == phaseFirst && s.kind == stepLinkRead && s.lexical == link && !swapped {
			swapped = true
			_ = os.Remove(link)
			symlink(t, filepath.Join(base, "outside", "x"), link)
		}
	}}
	got, reason, err := readAll(t, w, link, []string{nginx})
	if !swapped {
		t.Fatal("hook did not run")
	}
	if strings.Contains(got, "secret") {
		t.Fatal("read a file outside the approved roots")
	}
	if !(err == nil && got == "good") && reason != ReasonSymlinkEscape && reason != ReasonChangedDuringWalk {
		t.Fatalf("content=%q reason=%q err=%v", got, reason, err)
	}
	t.Logf("symlink swap outcome: reason=%q", reason)
}

func TestMoveOutOfRootIsChangedDuringWalk(t *testing.T) {
	base := fixture(t)
	ssl := filepath.Join(base, "etc", sslPathComponent)
	certs := filepath.Join(ssl, "certs")
	writeFile(t, filepath.Join(certs, "a.pem"), "moved content", 0o644)
	if err := os.MkdirAll(filepath.Join(base, "outside"), 0o755); err != nil {
		t.Fatal(err)
	}
	moved := false
	w := &walker{hook: func(s walkStep) {
		if s.phase == phaseFirst && s.kind == stepOpened && s.lexical == certs && !moved {
			moved = true
			if err := os.Rename(certs, filepath.Join(base, "outside", "certs")); err != nil {
				t.Error(err)
			}
		}
	}}
	var read int
	w.wrapReader = func(r io.Reader) io.Reader { return countingReader{r: r, n: &read} }
	got, reason, err := readAll(t, w, filepath.Join(certs, "a.pem"), []string{ssl})
	if !moved {
		t.Fatal("hook did not run")
	}
	wantReason(t, reason, err, ReasonChangedDuringWalk)
	if read != 0 || got != "" {
		t.Fatalf("recording reader saw %d bytes", read)
	}
}

type countingReader struct {
	r io.Reader
	n *int
}

func (c countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	*c.n += n
	return n, err
}

func TestLinkTargetChangeBeforeRewalkIsChangedDuringWalk(t *testing.T) {
	base := fixture(t)
	nginx := filepath.Join(base, "etc/nginx")
	writeFile(t, filepath.Join(nginx, "sites-available", "x"), "x", 0o644)
	writeFile(t, filepath.Join(nginx, "sites-available", "y"), "y", 0o644)
	link := filepath.Join(nginx, "sites-enabled", "x")
	symlink(t, filepath.Join(nginx, "sites-available", "x"), link)
	w := &walker{hook: func(s walkStep) {
		if s.phase == phaseFirst && s.kind == stepFinalOpened {
			_ = os.Remove(link)
			symlink(t, filepath.Join(nginx, "sites-available", "y"), link)
		}
	}}
	_, reason, err := readAll(t, w, link, []string{nginx})
	wantReason(t, reason, err, ReasonChangedDuringWalk)
}

func TestSymlinkedRootAndAncestorNeedAllowRoot(t *testing.T) {
	base := fixture(t)
	writeFile(t, filepath.Join(base, "usr", "share", sslPathComponent, "cert.pem"), "shared", 0o644)
	symlink(t, filepath.Join(base, "usr", "share", sslPathComponent), filepath.Join(base, "etc", sslPathComponent))
	p := filepath.Join(base, "etc", sslPathComponent, "cert.pem")
	_, reason, err := readAll(t, defaultWalker, p, []string{filepath.Join(base, "etc", sslPathComponent)})
	perr := wantReason(t, reason, err, ReasonSymlinkEscape)
	if want := "pass --allow-root " + filepath.Join(base, "usr", "share", sslPathComponent); !strings.Contains(perr.Detail, want) {
		t.Fatalf("detail=%q; want %q", perr.Detail, want)
	}
	got, _, err := readAll(t, defaultWalker, p, []string{filepath.Join(base, "etc", sslPathComponent), filepath.Join(base, "usr", "share", sslPathComponent)})
	if err != nil || got != "shared" {
		t.Fatalf("with --allow-root: content=%q err=%v", got, err)
	}

	base = fixture(t)
	writeFile(t, filepath.Join(base, "real-etc/ssh", "sshd_config"), "Port 22", 0o644)
	symlink(t, filepath.Join(base, "real-etc"), filepath.Join(base, "etc"))
	p = filepath.Join(base, "etc/ssh", "sshd_config")
	_, reason, err = readAll(t, defaultWalker, p, []string{filepath.Join(base, "etc/ssh")})
	perr = wantReason(t, reason, err, ReasonSymlinkEscape)
	if want := "pass --allow-root " + filepath.Join(base, "real-etc/ssh"); !strings.Contains(perr.Detail, want) {
		t.Fatalf("detail=%q; want %q", perr.Detail, want)
	}
	got, _, err = readAll(t, defaultWalker, p, []string{filepath.Join(base, "etc/ssh"), filepath.Join(base, "real-etc/ssh")})
	if err != nil || got != "Port 22" {
		t.Fatalf("with --allow-root: content=%q err=%v", got, err)
	}
}

func TestGlobLetsEncryptLiveThroughLinks(t *testing.T) {
	base := fixture(t)
	le := filepath.Join(base, "etc/letsencrypt")
	for _, site := range []string{"a.example.org", "b.example.org"} {
		writeFile(t, filepath.Join(le, "archive", site, "cert1.pem"), site, 0o644)
		symlink(t, "../../archive/"+site+"/cert1.pem", filepath.Join(le, "live", site, "cert.pem"))
	}
	writeFile(t, filepath.Join(le, "archive", "c.example.org", "cert.pem"), "c", 0o644)
	symlink(t, "../archive/c.example.org", filepath.Join(le, "live", "c.example.org"))
	writeFile(t, filepath.Join(le, "live", "README"), "not a site", 0o644)
	res := Glob(filepath.Join(le, "live", string(testPathGlobWildcard), "cert.pem"), []string{le})
	if res.Err != nil || res.Truncated || len(res.Matches) != 3 {
		t.Fatalf("matches=%v truncated=%v err=%v", res.Matches, res.Truncated, res.Err)
	}
	for _, m := range res.Matches {
		f, _, reason, err := OpenUnderRoots(m, []string{le})
		if err != nil {
			t.Fatalf("%s: reason=%q err=%v", m, reason, err)
		}
		f.Close()
	}
}

func TestGlobCaddyFixedDepth(t *testing.T) {
	base := fixture(t)
	root := filepath.Join(base, "var", "lib", "caddy")
	certs := filepath.Join(root, ".local", "share", "caddy", "certificates")
	writeFile(t, filepath.Join(certs, "acme-v02", "example.org", "example.org.crt"), "crt", 0o644)
	writeFile(t, filepath.Join(certs, "acme-v02", "example.org", "example.org.key"), "key", 0o600)
	writeFile(t, filepath.Join(certs, "acme-v02", "www.example.org", "www.example.org.crt"), "crt", 0o644)
	writeFile(t, filepath.Join(certs, "acme-v02", "example.org", "deeper", "x.crt"), "fourth level", 0o644)
	matches, truncated, reason, err := GlobUnderRoots(filepath.Join(certs, string(testPathGlobWildcard), string(testPathGlobWildcard), "*.crt"), []string{root})
	want := []string{filepath.Join(certs, "acme-v02", "example.org", "example.org.crt"), filepath.Join(certs, "acme-v02", "www.example.org", "www.example.org.crt")}
	if err != nil || truncated || reason != ReasonNone || fmt.Sprint(matches) != fmt.Sprint(want) {
		t.Fatalf("matches=%v truncated=%v reason=%q err=%v", matches, truncated, reason, err)
	}
}

func TestGlobLiteralAndNoMatch(t *testing.T) {
	base := fixture(t)
	root := filepath.Join(base, "etc/ssh")
	writeFile(t, filepath.Join(root, "sshd_config"), "x", 0o644)
	matches, truncated, reason, err := GlobUnderRoots(filepath.Join(root, "sshd_config"), []string{root})
	if err != nil || truncated || reason != ReasonNone || len(matches) != 1 || matches[0] != filepath.Join(root, "sshd_config") {
		t.Fatalf("literal: matches=%v reason=%q err=%v", matches, reason, err)
	}
	matches, truncated, reason, err = GlobUnderRoots(filepath.Join(root, "sshd_config.d", "*.conf"), []string{root})
	if err != nil || truncated || reason != ReasonNone || len(matches) != 0 {
		t.Fatalf("no match: matches=%v reason=%q err=%v", matches, reason, err)
	}
	matches, _, reason, err = GlobUnderRoots(filepath.Join(root, "*.pub"), []string{root})
	if err != nil || reason != ReasonNone || len(matches) != 0 {
		t.Fatalf("no match in existing dir: matches=%v reason=%q err=%v", matches, reason, err)
	}
}

func TestGlobReportsFinalDirectoryMatches(t *testing.T) {
	base := fixture(t)
	root := filepath.Join(base, "etc/apache2")
	dir := filepath.Join(root, "conf-enabled", "site.d")
	file := filepath.Join(root, "conf-enabled", "site.conf")
	writeFile(t, filepath.Join(dir, "nested.conf"), "x", 0o644)
	writeFile(t, file, "x", 0o644)
	result := Glob(filepath.Join(root, "conf-enabled", string(testPathGlobWildcard)), []string{root})
	if result.Err != nil || result.Truncated || len(result.Matches) != 1 || result.Matches[0] != file || len(result.DirectoryMatches) != 1 || result.DirectoryMatches[0] != dir {
		t.Fatalf("matches=%v directory matches=%v truncated=%v err=%v", result.Matches, result.DirectoryMatches, result.Truncated, result.Err)
	}
}

func TestGlobUnreadableDirectoryIsRootRequired(t *testing.T) {
	skipIfRoot(t)
	base := fixture(t)
	root := filepath.Join(base, "var", "lib", "caddy")
	certs := filepath.Join(root, "certificates")
	writeFile(t, filepath.Join(certs, "issuer-a", "site", "site.crt"), "crt", 0o644)
	writeFile(t, filepath.Join(certs, "open-issuer", "site", "site.crt"), "crt", 0o644)
	for _, tc := range []struct{ name, blocked string }{
		{"first level", certs},
		{"second level", filepath.Join(certs, "issuer-a")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.Chmod(tc.blocked, 0); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(tc.blocked, 0o755)
			res := Glob(filepath.Join(certs, string(testPathGlobWildcard), string(testPathGlobWildcard), "*.crt"), []string{root})
			if res.Reason != ReasonRootRequired || res.Err == nil || res.Err.Component != tc.blocked || !strings.HasSuffix(res.Err.Detail, RootRequiredHint) {
				t.Fatalf("reason=%q err=%+v; want root_required naming %s", res.Reason, res.Err, tc.blocked)
			}
		})
	}
}

type recordingLister struct {
	inner dirLister
	calls *[]int
}

func (r recordingLister) ReadDir(n int) ([]fs.DirEntry, error) {
	*r.calls = append(*r.calls, n)
	return r.inner.ReadDir(n)
}

func TestGlobDirectoryCapReadsInBatches(t *testing.T) {
	base := fixture(t)
	root := filepath.Join(base, "etc", "caddy")
	dir := filepath.Join(root, "conf.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5000; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%04d", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var calls []int
	w := &walker{newLister: func(f *os.File) dirLister { return recordingLister{inner: f, calls: &calls} }}
	res := w.glob(filepath.Join(dir, string(testPathGlobWildcard)), []string{root})
	if !res.Truncated || res.TruncatedDetail != "more than 4096 entries in "+dir {
		t.Fatalf("truncated=%v detail=%q", res.Truncated, res.TruncatedDetail)
	}
	if len(res.Matches) != maxGlobMatches {
		t.Fatalf("matches=%d", len(res.Matches))
	}
	if len(calls) != 17 {
		t.Fatalf("ReadDir called %d times; want 17 batches (4097 entries seen)", len(calls))
	}
	for _, n := range calls {
		if n != 256 {
			t.Fatalf("batch size %d; want 256", n)
		}
	}
}

func TestGlobMatchCap(t *testing.T) {
	base := fixture(t)
	root := filepath.Join(base, "etc/nginx")
	dir := filepath.Join(root, "conf.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 300; i++ {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("s%03d.conf", i)), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	res := Glob(filepath.Join(dir, "*.conf"), []string{root})
	if len(res.Matches) != 256 || !res.Truncated || res.TruncatedDetail != "more than 256 matches" {
		t.Fatalf("matches=%d truncated=%v detail=%q", len(res.Matches), res.Truncated, res.TruncatedDetail)
	}
}

func TestGlobPatternBounds(t *testing.T) {
	for _, bad := range []string{"/a/*/*/*/*.conf", "/etc/caddy/**/*.json", "etc/*.conf", "/etc/[/*.conf", "/etc/../x/*"} {
		if err := CheckPattern(bad); !errors.Is(err, ErrBadPattern) {
			t.Errorf("%s: err=%v", bad, err)
		}
		if res := Glob(bad, []string{"/etc"}); res.Err == nil || len(res.Matches) != 0 {
			t.Errorf("%s: glob accepted", bad)
		}
	}
	if err := CheckPattern("/var/lib/caddy/.local/share/caddy/certificates/*/*/*.crt"); err != nil {
		t.Fatal(err)
	}
}

// safeBase returns a directory whose whole chain passes the --allow-root
// safe-path check, or skips when none is available on this host.
func safeBase(t *testing.T) string {
	t.Helper()
	var candidates []string
	if dir, err := filepath.EvalSymlinks(t.TempDir()); err == nil {
		candidates = append(candidates, dir)
	}
	if dir, err := os.UserCacheDir(); err == nil {
		candidates = append(candidates, dir)
	}
	if dir, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, dir)
	}
	if dir, err := os.Getwd(); err == nil {
		candidates = append(candidates, dir)
	}
	for _, c := range candidates {
		resolved, err := filepath.EvalSymlinks(c)
		if err != nil {
			continue
		}
		if _, err := ValidateOperatorRoot(resolved); err != nil {
			continue
		}
		dir, err := os.MkdirTemp(resolved, "discover-allowroot-")
		if err != nil {
			continue
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		return dir
	}
	t.Skip("no directory with a safe ancestor chain is writable here")
	return ""
}

func TestAllowRootSafePathCheck(t *testing.T) {
	if dir, err := ValidateOperatorRoot("/usr"); err != nil || dir != "/usr" {
		t.Fatalf("/usr rejected: %v", err)
	}
	base := safeBase(t)
	mk := func(p string, mode os.FileMode) {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
	}
	ok := filepath.Join(base, "allowed", "certs")
	mk(filepath.Join(base, "allowed"), 0o755)
	mk(ok, 0o755)
	if _, err := ValidateOperatorRoot(ok); err != nil {
		t.Fatalf("0755 chain rejected: %v", err)
	}
	groupWritable := filepath.Join(base, "gw")
	mk(groupWritable, 0o775)
	worldAncestor := filepath.Join(base, "world")
	mk(filepath.Join(worldAncestor, "d"), 0o755)
	mk(worldAncestor, 0o777)
	sticky := filepath.Join(base, "sticky")
	mk(filepath.Join(sticky, "d"), 0o755)
	mk(sticky, os.ModeSticky|0o777)
	for _, tc := range []struct{ dir, component string }{
		{groupWritable, groupWritable},
		{filepath.Join(worldAncestor, "d"), worldAncestor},
		{filepath.Join(sticky, "d"), sticky},
	} {
		_, err := ValidateOperatorRoot(tc.dir)
		var unsafe *UnsafeRootError
		if !errors.As(err, &unsafe) || unsafe.Component != tc.component {
			t.Fatalf("%s: err=%v; want component %s", tc.dir, err, tc.component)
		}
		if want := tc.component + " is group/other-writable"; err.Error() != want {
			t.Fatalf("message %q; want %q", err.Error(), want)
		}
	}
}

func TestBoundedConfigReadExactBoundary(t *testing.T) {
	base := fixture(t)
	root := filepath.Join(base, "etc", "caddy")
	writeFile(t, filepath.Join(root, "exact"), strings.Repeat("a", MaxConfigFileBytes), 0o644)
	writeFile(t, filepath.Join(root, "over"), strings.Repeat("a", MaxConfigFileBytes+1), 0o644)
	data, _, _, err := ReadFileUnderRoots(filepath.Join(root, "exact"), []string{root}, MaxConfigFileBytes)
	if err != nil || len(data) != MaxConfigFileBytes {
		t.Fatalf("exact: len=%d err=%v", len(data), err)
	}
	_, _, _, err = ReadFileUnderRoots(filepath.Join(root, "over"), []string{root}, MaxConfigFileBytes)
	var tooLarge *ErrTooLarge
	if !errors.As(err, &tooLarge) || err.Error() != "larger than 1 MiB" {
		t.Fatalf("over: err=%v", err)
	}
}

func TestDotDotAndRelativeInputRejected(t *testing.T) {
	for _, p := range []string{"/etc/ssh/../shadow", "etc/ssh/sshd_config", "/etc/ssh/\x00x"} {
		f, _, _, err := OpenUnderRoots(p, []string{"/etc"})
		if f != nil {
			f.Close()
		}
		if !errors.Is(err, ErrInvalidPath) {
			t.Errorf("%q: err=%v", p, err)
		}
	}
}

func TestSymlinkErrnoOnThisKernel(t *testing.T) {
	base := fixture(t)
	writeFile(t, filepath.Join(base, "real/file"), "x", 0o644)
	symlink(t, filepath.Join(base, "real"), filepath.Join(base, "dirlink"))
	symlink(t, filepath.Join(base, "real/file"), filepath.Join(base, "filelink"))
	_, dirErr := syscall.Open(filepath.Join(base, "dirlink"), dirFlags, 0)
	_, fileErr := syscall.Open(filepath.Join(base, "filelink"), fileFlags, 0)
	t.Logf("O_DIRECTORY|O_NOFOLLOW on a symlink: errno %d (%v)", errnoOf(dirErr), dirErr)
	t.Logf("final O_NOFOLLOW open on a symlink: errno %d (%v)", errnoOf(fileErr), fileErr)
	for _, err := range []error{dirErr, fileErr} {
		if e := errnoOf(err); e != syscall.ELOOP && e != syscall.ENOTDIR {
			t.Fatalf("unexpected errno %v", err)
		}
	}
	got, _, err := readAll(t, defaultWalker, filepath.Join(base, "dirlink/file"), []string{base})
	if err != nil || got != "x" {
		t.Fatalf("directory link re-entry: %q %v", got, err)
	}
	got, _, err = readAll(t, defaultWalker, filepath.Join(base, "filelink"), []string{base})
	if err != nil || got != "x" {
		t.Fatalf("file link re-entry: %q %v", got, err)
	}
}

func openFDCount(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skip("/proc/self/fd unavailable")
	}
	return len(entries)
}

func TestNoDescriptorLeaks(t *testing.T) {
	base := fixture(t)
	le := filepath.Join(base, "etc/letsencrypt")
	writeFile(t, filepath.Join(le, "archive", "s", "cert1.pem"), "c", 0o644)
	symlink(t, "../../archive/s/cert1.pem", filepath.Join(le, "live", "s", "cert.pem"))
	symlink(t, "/root/x", filepath.Join(le, "live", "bad", "cert.pem"))
	mkfifo(t, filepath.Join(le, "fifo"))
	moving := filepath.Join(le, "live", "s")
	flip := &walker{hook: func(s walkStep) {
		if s.phase == phaseRewalk && s.kind == stepOpened && s.lexical == moving {
			_ = os.Rename(filepath.Join(le, "archive", "s"), filepath.Join(le, "archive", "t"))
		}
	}}
	before := openFDCount(t)
	for i := 0; i < 1000; i++ {
		for _, p := range []string{
			filepath.Join(le, "live", "s", "cert.pem"),
			filepath.Join(le, "live", "bad", "cert.pem"),
			filepath.Join(le, "fifo"),
			filepath.Join(le, "missing"),
			filepath.Join(base, "outside"),
		} {
			if f, _, _, _ := OpenUnderRoots(p, []string{le}); f != nil {
				f.Close()
			}
		}
		if d, _, _, _ := OpenDirUnderRoots(filepath.Join(le, "live"), []string{le}); d != nil {
			d.Close()
		}
		f, _, reason, _ := flip.openFile(filepath.Join(le, "live", "s", "cert.pem"), []string{le})
		if f != nil {
			f.Close()
		}
		if reason != ReasonChangedDuringWalk {
			t.Fatalf("re-walk failure case returned %q", reason)
		}
		if err := os.Rename(filepath.Join(le, "archive", "t"), filepath.Join(le, "archive", "s")); err != nil {
			t.Fatal(err)
		}
		_ = Glob(filepath.Join(le, "live", string(testPathGlobWildcard), "cert.pem"), []string{le})
	}
	if after := openFDCount(t); after != before {
		t.Fatalf("open descriptors %d before, %d after 1000 walks", before, after)
	}
}

func TestPermissionDeniedIsRootRequired(t *testing.T) {
	skipIfRoot(t)
	base := fixture(t)
	ssh := filepath.Join(base, "etc/ssh")
	writeFile(t, filepath.Join(ssh, "locked"), "x", 0)
	writeFile(t, filepath.Join(ssh, "closed-dir", "inner.conf"), "x", 0o644)
	if err := os.Chmod(filepath.Join(ssh, "closed-dir"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(ssh, "closed-dir"), 0o755) })
	anc := filepath.Join(base, "0000dir")
	writeFile(t, filepath.Join(anc, "etc/ssh", "sshd_config"), "x", 0o644)
	if err := os.Chmod(anc, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(anc, 0o755) })
	writeFile(t, filepath.Join(ssh, "group-readable"), "group content", 0o640)
	for _, tc := range []struct{ path, root, component string }{
		{filepath.Join(ssh, "locked"), ssh, filepath.Join(ssh, "locked")},
		{filepath.Join(ssh, "closed-dir", "inner.conf"), ssh, filepath.Join(ssh, "closed-dir")},
		{filepath.Join(anc, "etc/ssh", "sshd_config"), filepath.Join(anc, "etc/ssh"), anc},
	} {
		_, reason, err := readAll(t, defaultWalker, tc.path, []string{tc.root})
		perr := wantReason(t, reason, err, ReasonRootRequired)
		if perr.Component != tc.component || perr.Detail != tc.component+": "+RootRequiredHint {
			t.Fatalf("component=%q detail=%q; want %q", perr.Component, perr.Detail, tc.component)
		}
	}
	got, _, err := readAll(t, defaultWalker, filepath.Join(ssh, "group-readable"), []string{ssh})
	if err != nil || got != "group content" {
		t.Fatalf("0640 file: %q %v", got, err)
	}
}

func TestGlobDescentMovedOutIsChangedDuringWalk(t *testing.T) {
	base := fixture(t)
	root := filepath.Join(base, "var/lib/caddy")
	certs := filepath.Join(root, "certificates")
	writeFile(t, filepath.Join(certs, "issuer-a", "site", "site.crt"), "a", 0o644)
	writeFile(t, filepath.Join(certs, "issuer-b", "site", "site.crt"), "b", 0o644)
	if err := os.MkdirAll(filepath.Join(base, "outside"), 0o755); err != nil {
		t.Fatal(err)
	}
	moved := false
	var listed []string
	w := &walker{
		hook: func(s walkStep) {
			if s.phase == phaseFirst && s.kind == stepOpened && s.lexical == filepath.Join(certs, "issuer-a") && !moved {
				moved = true
				if err := os.Rename(filepath.Join(certs, "issuer-a"), filepath.Join(base, "outside", "issuer-a")); err != nil {
					t.Error(err)
				}
			}
		},
		newLister: func(f *os.File) dirLister {
			listed = append(listed, f.Name())
			return f
		},
	}
	res := w.glob(filepath.Join(certs, string(testPathGlobWildcard), string(testPathGlobWildcard), "*.crt"), []string{root})
	if !moved {
		t.Fatal("hook did not run")
	}
	if res.Reason != ReasonChangedDuringWalk || res.Err == nil || res.Err.Component != filepath.Join(certs, "issuer-a") {
		t.Fatalf("reason=%q err=%+v", res.Reason, res.Err)
	}
	want := []string{filepath.Join(certs, "issuer-b", "site", "site.crt")}
	if fmt.Sprint(res.Matches) != fmt.Sprint(want) {
		t.Fatalf("matches %v", res.Matches)
	}
	for _, l := range listed {
		if strings.Contains(l, "issuer-a") {
			t.Fatalf("listed the moved directory %s", l)
		}
	}
}

func TestGlobDescentsPassTheRewalkOnValidLinks(t *testing.T) {
	base := fixture(t)
	le := filepath.Join(base, "etc/letsencrypt")
	writeFile(t, filepath.Join(le, "archive", "a.example.org", "cert.pem"), "a", 0o644)
	symlink(t, "../archive/a.example.org", filepath.Join(le, "live", "a.example.org"))
	writeFile(t, filepath.Join(le, "live", "b.example.org", "cert.pem"), "b", 0o644)
	var rewalks int
	w := &walker{hook: func(s walkStep) {
		if s.phase == phaseRewalk && s.kind == stepOpened && strings.HasSuffix(s.lexical, ".example.org") {
			rewalks++
		}
	}}
	res := w.glob(filepath.Join(le, "live", string(testPathGlobWildcard), "cert.pem"), []string{le})
	if res.Err != nil || len(res.Matches) != 2 || rewalks < 2 {
		t.Fatalf("matches=%v err=%v rewalks=%d", res.Matches, res.Err, rewalks)
	}
}

func TestGlobWorkBudget(t *testing.T) {
	base := fixture(t)
	root := filepath.Join(base, "var/lib/caddy")
	certs := filepath.Join(root, "certificates")
	for i := 0; i < 4; i++ {
		for j := 0; j < 5; j++ {
			writeFile(t, filepath.Join(certs, fmt.Sprintf("i%d", i), fmt.Sprintf("s%d", j), "x.crt"), "x", 0o644)
		}
	}
	pattern := filepath.Join(certs, string(testPathGlobWildcard), string(testPathGlobWildcard), "*.crt")
	if res := Glob(pattern, []string{root}); res.Truncated || len(res.Matches) != 20 {
		t.Fatalf("default budget: matches=%d truncated=%v", len(res.Matches), res.Truncated)
	}
	res := (&walker{globDirs: 10}).glob(pattern, []string{root})
	if !res.Truncated || res.TruncatedDetail != "glob work budget: more than 10 directories descended" || len(res.Matches) >= 20 {
		t.Fatalf("dirs budget: matches=%d truncated=%v detail=%q", len(res.Matches), res.Truncated, res.TruncatedDetail)
	}
	res = (&walker{globEntries: 12}).glob(pattern, []string{root})
	if !res.Truncated || res.TruncatedDetail != "glob work budget: more than 12 entries listed" || len(res.Matches) >= 20 {
		t.Fatalf("entries budget: matches=%d truncated=%v detail=%q", len(res.Matches), res.Truncated, res.TruncatedDetail)
	}
}

type testAggregateGlobBudget struct {
	max, directories, entries int
}

func (budget *testAggregateGlobBudget) ReserveGlobDirectory() bool {
	if budget.directories+budget.entries >= budget.max {
		return false
	}
	budget.directories++
	return true
}

func (budget *testAggregateGlobBudget) RemainingGlobEntries() int {
	return budget.max - budget.directories - budget.entries
}

func (budget *testAggregateGlobBudget) ReserveGlobEntries(count int) bool {
	if count < 0 || count > budget.RemainingGlobEntries() {
		return false
	}
	budget.entries += count
	return true
}

func TestGlobWithBudgetStopsInsideOneLargeDirectory(t *testing.T) {
	base := fixture(t)
	root := filepath.Join(base, "var/lib/pqcmap")
	dir := filepath.Join(root, "glob")
	for i := 0; i < 200; i++ {
		writeFile(t, filepath.Join(dir, fmt.Sprintf("entry-%03d.other", i)), "x", 0o644)
	}
	budget := &testAggregateGlobBudget{max: 64}
	pattern := filepath.Join(dir, "*.absent")
	result := GlobWithBudget(pattern, []string{root}, budget)
	if !result.Truncated || result.TruncatedDetail != "aggregate glob entry budget exceeded" {
		t.Fatalf("truncated=%v detail=%q", result.Truncated, result.TruncatedDetail)
	}
	if result.Entries != 63 || budget.entries != 63 || budget.directories != 1 {
		t.Fatalf("glob work entries=%d dirs=%d budget entries=%d dirs=%d", result.Entries, result.Directories, budget.entries, budget.directories)
	}
}

func TestGlobDefaultDirectoryBudget(t *testing.T) {
	base := fixture(t)
	root := filepath.Join(base, "var/lib/caddy")
	certs := filepath.Join(root, "certificates")
	for i := 0; i < 70; i++ {
		for j := 0; j < 70; j++ {
			if err := os.MkdirAll(filepath.Join(certs, fmt.Sprintf("i%02d", i), fmt.Sprintf("s%02d", j)), 0o755); err != nil {
				t.Fatal(err)
			}
		}
	}
	res := Glob(filepath.Join(certs, string(testPathGlobWildcard), string(testPathGlobWildcard), "*.crt"), []string{root})
	if !res.Truncated || res.TruncatedDetail != fmt.Sprintf("glob work budget: more than %d directories descended", maxGlobDirs) {
		t.Fatalf("truncated=%v detail=%q", res.Truncated, res.TruncatedDetail)
	}
}

func TestResolvedIsTheWalkResult(t *testing.T) {
	base := fixture(t)
	le := filepath.Join(base, "etc/letsencrypt")
	first := filepath.Join(le, "archive", "example.org", "cert1.pem")
	writeFile(t, first, "first", 0o644)
	writeFile(t, filepath.Join(le, "archive", "example.org", "cert2.pem"), "second", 0o644)
	link := filepath.Join(le, "live", "example.org", "cert.pem")
	symlink(t, "../../archive/example.org/cert1.pem", link)
	// The link is retargeted after the re-walk has verified the open file and
	// before the path is displayed: a name-based resolution done at display
	// time (filepath.EvalSymlinks) would describe cert2.pem, a file that was
	// never opened.
	swapped := false
	w := &walker{hook: func(s walkStep) {
		if s.phase == phaseRewalk && s.kind == stepOpened && s.lexical == first && !swapped {
			swapped = true
			_ = os.Remove(link)
			symlink(t, "../../archive/example.org/cert2.pem", link)
		}
	}}
	f, resolved, reason, err := w.openFile(link, []string{le})
	if err != nil || !swapped {
		t.Fatalf("reason=%q err=%v swapped=%v", reason, err, swapped)
	}
	defer f.Close()
	data, _ := io.ReadAll(f)
	if resolved != first || string(data) != "first" {
		t.Fatalf("resolved=%q content=%q; want the opened file %s", resolved, data, first)
	}
	plain := filepath.Join(le, "plain.pem")
	writeFile(t, plain, "p", 0o644)
	g, resolved, _, err := OpenUnderRoots(plain, []string{le})
	if err != nil || resolved != plain {
		t.Fatalf("plain: resolved=%q err=%v", resolved, err)
	}
	g.Close()
}
