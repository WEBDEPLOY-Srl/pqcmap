// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type dnsPrefixFiles struct{ base string }

func (f dnsPrefixFiles) Open(path string, roots []string) (*os.File, string, discover.Reason, error) {
	prefixed := make([]string, len(roots))
	for i, root := range roots {
		prefixed[i] = f.base + root
	}
	file, resolved, reason, err := discover.OpenUnderRoots(f.base+path, prefixed)
	return file, strings.TrimPrefix(resolved, f.base), reason, err
}
func (dnsPrefixFiles) Glob(string, []string) discover.GlobResult { return discover.GlobResult{} }

func TestDNSResolversAcceptsSystemdResolvConfSymlink(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("OpenUnderRoots filesystem walk is Linux-only")
	}
	base := t.TempDir()
	for _, dir := range []string{"etc", "run/systemd/resolve"} {
		if err := os.MkdirAll(filepath.Join(base, dir), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(base, "run/systemd/resolve/stub-resolv.conf")
	if err := os.WriteFile(target, []byte("# systemd-resolved\noptions edns0\nnameserver 192.0.2.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../run/systemd/resolve/stub-resolv.conf", filepath.Join(base, "etc/resolv.conf")); err != nil {
		t.Fatal(err)
	}
	selection, err := dnsResolvers("", dnsPrefixFiles{base})
	if err != nil || len(selection.servers) != 1 || selection.servers[0] != "192.0.2.53:53" {
		t.Fatalf("selection=%+v err=%v", selection, err)
	}
}

func TestDNSResolversRejectsRootSymlinkEscape(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("OpenUnderRoots filesystem walk is Linux-only")
	}
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/root/x", filepath.Join(base, "etc/resolv.conf")); err != nil {
		t.Fatal(err)
	}
	selection, err := dnsResolvers("", dnsPrefixFiles{base})
	if err == nil {
		t.Fatalf("accepted /root/x symlink: %+v", selection)
	}
	if len(selection.unchecked) != 1 || selection.unchecked[0].Reason != report.UncheckedSymlinkEscape {
		t.Fatalf("unchecked=%+v", selection.unchecked)
	}
}

type unsupportedResolverFiles struct{}

func (unsupportedResolverFiles) Open(string, []string) (*os.File, string, discover.Reason, error) {
	return nil, "", discover.ReasonUnsupportedPlatform, &discover.PathError{Reason: discover.ReasonUnsupportedPlatform}
}
func (unsupportedResolverFiles) Glob(string, []string) discover.GlobResult {
	return discover.GlobResult{}
}

func TestDNSResolversNamesResolverFlagOutsideLinux(t *testing.T) {
	_, err := dnsResolvers("", unsupportedResolverFiles{})
	if err == nil || !strings.Contains(err.Error(), "--resolver") {
		t.Fatalf("error=%v, want --resolver guidance", err)
	}
	selection, err := dnsResolvers("192.0.2.53", unsupportedResolverFiles{})
	if err != nil || len(selection.servers) != 1 {
		t.Fatalf("explicit resolver selection=%+v err=%v", selection, err)
	}
}
