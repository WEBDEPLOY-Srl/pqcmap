// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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

func TestDNSResolverConfigOpensOnceForMultipleTargets(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resolv.conf")
	if err := os.WriteFile(path, []byte("nameserver 192.0.2.53\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files := &countingResolverFiles{path: path}
	options, selection := configureDNSClients(scanOptions{timeout: time.Second}, files, &net.Dialer{}, "/srv/custom-resolver")
	if len(selection.servers) != 1 || files.opens != 1 {
		t.Fatalf("selection=%+v opens=%d", selection, files.opens)
	}
	allowed := false
	for _, root := range files.roots {
		allowed = allowed || root == "/srv/custom-resolver"
	}
	if !allowed {
		t.Fatalf("--allow-root was not applied to resolv.conf: roots=%v", files.roots)
	}
	for i := 0; i < 2; i++ {
		if _, err := dnsClient(context.Background(), options); err != nil {
			t.Fatal(err)
		}
	}
	if files.opens != 1 {
		t.Fatalf("resolv.conf opened per target: %d opens", files.opens)
	}
}

type countingResolverFiles struct {
	path  string
	opens int
	roots []string
}

func (f *countingResolverFiles) Open(path string, roots []string) (*os.File, string, discover.Reason, error) {
	if path != "/etc/resolv.conf" {
		return nil, "", discover.ReasonNotFound, os.ErrNotExist
	}
	f.opens++
	f.roots = append([]string(nil), roots...)
	file, err := os.Open(f.path)
	return file, f.path, discover.ReasonNone, err
}
func (*countingResolverFiles) Glob(string, []string) discover.GlobResult {
	return discover.GlobResult{}
}
