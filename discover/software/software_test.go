// SPDX-License-Identifier: Apache-2.0
package software

import (
	"bytes"
	"io"
	"path"
	"sort"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

type fakeOpener struct{ files map[string]string }

func (f fakeOpener) Open(p string, roots []string) io.ReadCloser {
	if data := f.ReadFile(p, roots); data != nil {
		return io.NopCloser(bytes.NewReader(data))
	}
	return nil
}

func (f fakeOpener) ReadFile(p string, roots []string) []byte {
	if c, ok := f.files[p]; ok {
		return []byte(c)
	}
	return nil
}

func (f fakeOpener) Glob(pattern string, roots []string) []string {
	var out []string
	for p := range f.files {
		if ok, _ := path.Match(pattern, p); ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

const dpkgFixture = `Package: openssh-server
Status: install ok installed
Priority: optional
Version: 1:9.2p1-2+deb12u3
Description: secure shell (SSH) server
 continuation Package: fake

Package: openssl
Status: deinstall ok config-files
Version: 3.0.15-1

Package: nginx
Status: install ok installed
Version: 1.22.1-9

Package: unrelated
Status: install ok installed
Version: 1.0
`

func TestDPKG(t *testing.T) {
	op := fakeOpener{files: map[string]string{DPKGStatus: dpkgFixture}}
	got, present, truncated := DPKG(op, map[string]bool{"openssh-server": true, "openssl": true, "nginx": true})
	if !present || truncated || len(got) != 2 {
		t.Fatalf("got %+v present=%v truncated=%v", got, present, truncated)
	}
	if got[0].Package != "openssh-server" || got[0].Version != "1:9.2p1-2+deb12u3" || got[0].Source != report.SoftwareSourceDPKG || got[0].Hint != "OpenSSH below 9.9 has no ML-KEM key exchange" {
		t.Fatalf("openssh entry %+v", got[0])
	}
	if _, present, _ := DPKG(fakeOpener{}, nil); present {
		t.Fatal("absent dpkg reported present")
	}
}

func TestDPKGBounded(t *testing.T) {
	big := strings.Repeat("Package: filler\nStatus: install ok installed\nVersion: 1\n\n", (maxStatusBytes/48)+10)
	_, present, truncated := parseDPKG(strings.NewReader(big), map[string]bool{})
	if !present || !truncated {
		t.Fatalf("present=%v truncated=%v", present, truncated)
	}
}

func TestPacman(t *testing.T) {
	op := fakeOpener{files: map[string]string{
		PacmanVersion:                                 "9\n",
		PacmanLocal + "/openssh-10.2p1-1/desc":        "%NAME%\nopenssh\n\n%VERSION%\n10.2p1-1\n",
		PacmanLocal + "/openssh-askpass-2.1.0-1/desc": "%NAME%\nopenssh-askpass\n\n%VERSION%\n2.1.0-1\n",
		PacmanLocal + "/caddy-2.10.0-1/desc":          "%NAME%\ncaddy\n\n%VERSION%\n2.10.0-1\n",
		PacmanLocal + "/openssl-3.5.0-1/desc":         "%NAME%\nopenssl\n%VERSION%\n3.5.0-1\n",
	}}
	got, present := Pacman(op, []string{"openssh", "openssl", "gnupg", "bad*"})
	if !present || len(got) != 2 || got[0].Package != "openssh" || got[0].Version != "10.2p1-1" || got[0].Hint != "OpenSSH 9.9 to 10.5 has no ML-DSA host keys" || got[1].Package != "openssl" {
		t.Fatalf("got %+v", got)
	}
	if _, present := Pacman(fakeOpener{}, []string{"openssh"}); present {
		t.Fatal("absent pacman reported present")
	}
}

func TestHint(t *testing.T) {
	for _, tc := range []struct{ pkg, version, want string }{
		{"openssh-server", "1:10.6p1-1", ""},
		{"openssh", "9.9p1-1", "OpenSSH 9.9 to 10.5 has no ML-DSA host keys"},
		{"openssh", "garbage", ""},
		{"caddy", "2.0", ""},
	} {
		if got := Hint(tc.pkg, tc.version); got != tc.want {
			t.Errorf("%s %s: %q", tc.pkg, tc.version, got)
		}
	}
}
