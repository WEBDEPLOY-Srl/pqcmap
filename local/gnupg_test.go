// SPDX-License-Identifier: Apache-2.0
package local

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/discover"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/gnupg"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// colon builds one --with-colons record with 20 fields.
func colon(fields map[int]string) string {
	f := make([]string, 20)
	for i, v := range fields {
		f[i-1] = v
	}
	return strings.Join(f, ":") + "\n"
}

func key(record, validity, length, algo, id, expires, caps, curve string) string {
	return colon(map[int]string{1: record, 2: validity, 3: length, 4: algo, 5: id, 6: "1700000000", 7: expires, 12: caps, 17: curve})
}

const exp = "1900000000"

var (
	pub     = string(gnupg.RecordPublicKey)
	sub     = string(gnupg.RecordSubkey)
	revoked = "r"
)

var colonFixture = key(pub, "u", "3072", "1", "0000000000000001", "", "scESC", "") +
	colon(map[int]string{1: "fpr", 10: "0123456789ABCDEF0123456789ABCDEF00000001"}) +
	"uid:u::::1700000000::::Alice Example <alice@example.org>::::::::::\n" +
	key(sub, "u", "255", "22", "0000000000000002", exp, "s", string(gnupg.CurveEd25519)) +
	key(sub, "u", "256", "19", "0000000000000003", exp, "s", string(gnupg.CurveNISTP256)) +
	key(sub, "u", "384", "19", "0000000000000004", exp, "s", string(gnupg.CurveNISTP384)) +
	key(sub, "u", "521", "18", "0000000000000005", exp, "e", string(gnupg.CurveNISTP521)) +
	key(sub, "u", "768", "8", "0000000000000006", exp, "e", "ky768_cv25519") +
	key(sub, "u", "1024", "8", "0000000000000007", exp, "e", "ky1024_cv448") +
	key(sub, "u", "0", "30", "0000000000000008", exp, "s", "") +
	key(sub, "u", "0", "35", "0000000000000009", exp, "e", "") +
	key(sub, "u", "0", "36", "000000000000000A", exp, "s", "") +
	key(sub, "u", "0", "41", "000000000000000B", exp, "s", "") +
	key(pub, "u", "1024", "17", "000000000000000C", exp, "scSC", "") +
	key(sub, revoked, "2048", "1", "000000000000000D", exp, "e", "") +
	"pub:u:notanumber:1:000000000000000E:::::::sc:\n" +
	"pub:u:2048:1:ZZZZZZZZZZZZZZZZ::::::::sc:\n" +
	"\x1b[31mgarbage\x07\n" +
	"tru::1:1700000000:0:3:1:5\n"

func gnupgHomeDir(t *testing.T, mode os.FileMode) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "home", ".gnupg")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "pubring.kbx"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

func gnupgOptions(home string, euid int, ex *recordingExec) Options {
	return Options{
		Privilege: fakePrivilege{euid: euid}, Profile: catalog.Pragmatic, Exec: ex,
		Getenv:     func(k string) string { return map[string]string{gnupgHomeEnv: home}[k] },
		LookupHome: func(int) (string, error) { return "/nonexistent-passwd-home", nil },
		DocURL:     func(catalog.CheckID, catalog.Reason) string { return "https://example.org/doc" },
		OpenDir:    trustAbove(filepath.Dir(filepath.Dir(home))),
	}
}

// trustAbove runs the real chain walk but reports the components above base
// (system directories and the sticky temporary directory, which a test
// cannot make safe) as root-owned 0755. Every directory the test creates
// keeps the stats its descriptor returned, so the test's own modes decide.
func trustAbove(base string) func(string, []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
	return func(p string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
		d, chain, reason, err := discover.OpenDirChainUnderRoots(p, roots)
		for i := range chain {
			if chain[i].Path != base && !strings.HasPrefix(chain[i].Path, base+"/") {
				chain[i].Uid, chain[i].Mode = 0, syscall.S_IFDIR|0o755
			}
		}
		return d, chain, reason, err
	}
}

// syntheticChain opens a real directory but reports the given chain, for
// owners a non-root test cannot create.
func syntheticChain(dir string, chain []discover.ChainStat) func(string, []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
	return func(string, []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
		d, err := os.Open(dir)
		return d, chain, discover.ReasonNone, err
	}
}

func gpgExec(out string) *recordingExec {
	return &recordingExec{available: map[Program]bool{ProgramGPG: true, ProgramGPGLocal: true}, out: []byte(out)}
}

func TestGnuPGKeyClasses(t *testing.T) {
	home := gnupgHomeDir(t, 0o700)
	ex := gpgExec(colonFixture)
	res := RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), ex))
	if res.Target == nil {
		t.Fatalf("no target: %+v", res.Unchecked)
	}
	byKey := map[string][]string{}
	for _, f := range res.Target.Findings {
		id := f.Observed[string(catalog.EvidenceKeyID)].(string)
		byKey[id] = append(byKey[id], string(f.Reason))
	}
	wantKeys := map[string][]catalog.Reason{
		"0000000000000001": {catalog.ReasonGnuPGKeysRSA3072OrMore, catalog.ReasonGnuPGKeysNoExpiry},
		"0000000000000002": {catalog.ReasonGnuPGKeysCurve25519},
		"0000000000000003": {catalog.ReasonGnuPGKeysP256},
		"0000000000000004": {catalog.ReasonGnuPGKeysP384},
		"0000000000000005": {catalog.ReasonGnuPGKeysP521},
		"0000000000000006": {catalog.ReasonGnuPGKeysPQCompositeMLKEM768},
		"0000000000000007": {catalog.ReasonGnuPGKeysPQCompositeMLKEM1024},
		"0000000000000008": {catalog.ReasonGnuPGKeysPQCompositeMLDSA65Or44},
		"0000000000000009": {catalog.ReasonGnuPGKeysPQCompositeMLKEM768},
		"000000000000000A": {catalog.ReasonGnuPGKeysPQCompositeMLDSA87},
		"000000000000000B": {catalog.ReasonGnuPGKeysPQCompositeUnknown},
		"000000000000000C": {catalog.ReasonGnuPGKeysDSAOrElgamal},
	}
	if len(byKey) != len(wantKeys) {
		t.Fatalf("keys %v", byKey)
	}
	for id, rs := range wantKeys {
		sort.Strings(byKey[id])
		if !equal(byKey[id], want(rs...)) {
			t.Errorf("%s: %v want %v", id, byKey[id], rs)
		}
	}
	if len(res.Target.Errors) != 1 || res.Target.Errors[0].Code != codes.CodeParseError || !strings.Contains(res.Target.Errors[0].Message, "2 malformed key records") {
		t.Fatalf("errors %+v", res.Target.Errors)
	}
	if res.Target.Verdict != catalog.Fail {
		t.Fatalf("verdict %s", res.Target.Verdict)
	}
	if leaks(renderAll(t, res), "alice@example.org", "Alice Example", "garbage") {
		t.Fatal("user ID or hostile bytes in output")
	}
	if len(ex.calls) != 1 || ex.calls[0].argv() != "/usr/bin/gpg --batch --no-tty --no-options --no-autostart --trust-model always --no-auto-check-trustdb --with-colons --homedir "+home+" --list-keys" {
		t.Fatalf("calls %+v", ex.calls)
	}
}

func TestGnuPGOutputBound(t *testing.T) {
	home := gnupgHomeDir(t, 0o700)
	base := key(pub, "u", "3072", "1", "0000000000000001", exp, "sc", "")
	for _, tc := range []struct {
		size   int
		failed bool
	}{{MaxOutputBytes, false}, {MaxOutputBytes + 1, true}} {
		out := base + strings.Repeat("#", tc.size-len(base))
		res := RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), gpgExec(out)))
		failed := len(res.Target.Errors) == 1 && res.Target.Errors[0].Code == codes.CodeExecFailed && strings.Contains(res.Target.Errors[0].Message, "output larger than 1 MiB")
		if failed != tc.failed {
			t.Fatalf("size %d: errors %+v", tc.size, res.Target.Errors)
		}
	}
}

func TestGnuPGCandidateSelection(t *testing.T) {
	home := gnupgHomeDir(t, 0o700)
	ex := &recordingExec{available: map[Program]bool{ProgramGPGLocal: true}, out: []byte(colonFixture)}
	RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), ex))
	if len(ex.calls) != 1 || ex.calls[0].program != ProgramGPGLocal || !strings.HasPrefix(ex.calls[0].argv(), "/usr/local/bin/gpg ") {
		t.Fatalf("calls %+v", ex.calls)
	}
	ex = &recordingExec{available: map[Program]bool{}}
	res := RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), ex))
	if len(ex.calls) != 0 || res.Target.Errors[0].Code != codes.CodeNotFound {
		t.Fatalf("calls %+v target %+v", ex.calls, res.Target)
	}
}

func assertForeign(t *testing.T, res Result, ex *recordingExec, detail string) {
	t.Helper()
	if res.Target != nil || len(ex.calls) != 0 || len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedForeignKeyring || !strings.Contains(res.Unchecked[0].Detail, detail) {
		t.Fatalf("result %+v calls %+v", res, ex.calls)
	}
}

func TestGnuPGHomeSelection(t *testing.T) {
	t.Run("owned by another uid", func(t *testing.T) {
		home := gnupgHomeDir(t, 0o755)
		ex := gpgExec(colonFixture)
		assertForeign(t, RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid()+4242, ex)), ex, "not owned by uid")
	})
	t.Run("group writable own home", func(t *testing.T) {
		home := gnupgHomeDir(t, 0o775)
		ex := gpgExec(colonFixture)
		assertForeign(t, RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), ex)), ex, "group- or other-writable")
	})
	t.Run("missing", func(t *testing.T) {
		ex := gpgExec(colonFixture)
		assertForeign(t, RunGnuPG(context.Background(), gnupgOptions(filepath.Join(t.TempDir(), "absent"), os.Geteuid(), ex)), ex, "not found")
	})
	t.Run("relative", func(t *testing.T) {
		ex := gpgExec(colonFixture)
		assertForeign(t, RunGnuPG(context.Background(), gnupgOptions("relative/.gnupg", os.Geteuid(), ex)), ex, "not an absolute path")
	})
	t.Run("fifo", func(t *testing.T) {
		fifo := filepath.Join(t.TempDir(), "fifo")
		if err := syscall.Mkfifo(fifo, 0o600); err != nil {
			t.Skipf("mkfifo: %v", err)
		}
		ex := gpgExec(colonFixture)
		done := make(chan Result, 1)
		go func() { done <- RunGnuPG(context.Background(), gnupgOptions(fifo, os.Geteuid(), ex)) }()
		select {
		case res := <-done:
			assertForeign(t, res, ex, "not a directory")
		case <-time.After(time.Second):
			t.Fatal("FIFO as GNUPGHOME blocked")
		}
	})
	t.Run("no keyring file", func(t *testing.T) {
		home := gnupgHomeDir(t, 0o700)
		if err := os.Remove(filepath.Join(home, "pubring.kbx")); err != nil {
			t.Fatal(err)
		}
		ex := gpgExec(colonFixture)
		assertForeign(t, RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), ex)), ex, "no public keyring")
	})
	t.Run("own 0700 home", func(t *testing.T) {
		home := gnupgHomeDir(t, 0o700)
		ex := gpgExec(colonFixture)
		res := RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), ex))
		if res.Target == nil || len(ex.calls) != 1 || !strings.Contains(ex.calls[0].argv(), " --homedir "+home+" ") {
			t.Fatalf("result %+v calls %+v", res, ex.calls)
		}
	})
}

func TestGnuPGIgnoresHOMEInFavourOfPasswd(t *testing.T) {
	passwdHome := filepath.Dir(gnupgHomeDir(t, 0o700))
	other := filepath.Dir(gnupgHomeDir(t, 0o700))
	t.Setenv("HOME", other)
	t.Setenv(gnupgHomeEnv, "")
	ex := gpgExec(colonFixture)
	opt := gnupgOptions("", os.Geteuid(), ex)
	opt.OpenDir = trustAbove(filepath.Dir(passwdHome))
	opt.Getenv = os.Getenv
	opt.LookupHome = func(uid int) (string, error) {
		if uid != os.Geteuid() {
			t.Errorf("looked up uid %d", uid)
		}
		return passwdHome, nil
	}
	res := RunGnuPG(context.Background(), opt)
	if res.Target == nil || len(ex.calls) != 1 || !strings.Contains(ex.calls[0].argv(), " --homedir "+passwdHome+"/.gnupg ") {
		t.Fatalf("result %+v calls %+v", res, ex.calls)
	}
	for _, e := range ex.calls[0].args {
		if strings.HasPrefix(e, other) {
			t.Fatal("$HOME was used")
		}
	}
}

func TestPasswdHomeLookup(t *testing.T) {
	home, err := passwdHome(os.Geteuid())
	if err != nil {
		t.Skipf("no passwd entry for the test user: %v", err)
	}
	if !strings.HasPrefix(home, "/") {
		t.Fatalf("home %q", home)
	}
}

func TestGnuPGExitStatusKeepsOutput(t *testing.T) {
	home := gnupgHomeDir(t, 0o700)
	ex := gpgExec("")
	ex.err = &ExitError{Program: ProgramGPG, Status: 2, Output: []byte(key(pub, "u", "4096", "1", "0000000000000001", exp, "sc", ""))}
	res := RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), ex))
	if got := reasons(res.Target); !equal(got, want(catalog.ReasonGnuPGKeysRSA3072OrMore)) || res.Target.Errors[0].Message != "/usr/bin/gpg exited with status 2" {
		t.Fatalf("reasons %v errors %+v", got, res.Target.Errors)
	}
}

func TestGnuPGAncestorsMustBeRootOrEUIDOwnedAndNotWritable(t *testing.T) {
	home := gnupgHomeDir(t, 0o700)
	euid := os.Geteuid()
	dirMode := uint32(syscall.S_IFDIR | 0o755)
	homeStat := discover.ChainStat{Path: "/srv/app/keys", Mode: syscall.S_IFDIR | 0o700, Uid: uint32(euid)}
	for _, tc := range []struct {
		name   string
		parent discover.ChainStat
		detail string
	}{
		{"0755 parent owned by another uid", discover.ChainStat{Path: "/srv/app", Mode: dirMode, Uid: uint32(euid + 4242)}, "/srv/app is owned by uid"},
		{"group-writable root-owned parent", discover.ChainStat{Path: "/srv/app", Mode: syscall.S_IFDIR | 0o775}, "/srv/app is group- or other-writable"},
		{"sticky world-writable parent", discover.ChainStat{Path: "/srv/app", Mode: syscall.S_IFDIR | 0o1777}, "/srv/app is group- or other-writable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ex := gpgExec(colonFixture)
			opt := gnupgOptions(home, euid, ex)
			opt.OpenDir = syntheticChain(home, []discover.ChainStat{{Path: "/", Mode: dirMode}, {Path: "/srv", Mode: dirMode}, tc.parent, homeStat})
			assertForeign(t, RunGnuPG(context.Background(), opt), ex, tc.detail)
		})
	}
	// At euid 0 only root-owned ancestors are allowed.
	ex := gpgExec(colonFixture)
	opt := gnupgOptions(home, 0, ex)
	opt.OpenDir = syntheticChain(home, []discover.ChainStat{{Path: "/", Mode: dirMode}, {Path: "/srv", Mode: dirMode, Uid: 1000}, {Path: "/srv/keys", Mode: syscall.S_IFDIR | 0o700}})
	assertForeign(t, RunGnuPG(context.Background(), opt), ex, "/srv is owned by uid 1000")
	// Outside euid 0 an ancestor owned by the euid is accepted.
	ex = gpgExec(colonFixture)
	opt = gnupgOptions(home, euid, ex)
	opt.OpenDir = syntheticChain(home, []discover.ChainStat{{Path: "/", Mode: dirMode}, {Path: "/home/me", Mode: dirMode, Uid: uint32(euid)}, {Path: "/home/me/.gnupg", Mode: syscall.S_IFDIR | 0o700, Uid: uint32(euid)}})
	if res := RunGnuPG(context.Background(), opt); res.Target == nil || len(ex.calls) != 1 {
		t.Fatalf("euid-owned ancestor refused: %+v", res.Unchecked)
	}
}

func TestGnuPGAncestorCheckUsesTheRealWalk(t *testing.T) {
	// A directory the test makes group-writable, inside its own tree, is
	// caught through the stats of the walk's descriptors.
	base := t.TempDir()
	shared := filepath.Join(base, "shared")
	home := filepath.Join(shared, ".gnupg")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "pubring.kbx"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o775); err != nil {
		t.Fatal(err)
	}
	real, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	ex := gpgExec(colonFixture)
	assertForeign(t, RunGnuPG(context.Background(), gnupgOptions(real, os.Geteuid(), ex)), ex, filepath.Dir(real)+" is group- or other-writable")
	// Without the test seam the real chain decides; the temporary directory
	// refuses the home whenever it is in fact unsafe (sticky /tmp).
	if err := os.Chmod(shared, 0o755); err != nil {
		t.Fatal(err)
	}
	d, chain, _, err := discover.OpenDirChainUnderRoots(real, []string{real})
	if err != nil {
		t.Fatal(err)
	}
	d.Close()
	unsafe := ""
	for _, c := range chain[:len(chain)-1] {
		if detail := unsafeAncestor(c, os.Geteuid()); detail != "" && unsafe == "" {
			unsafe = detail
		}
	}
	if unsafe == "" {
		t.Skip("the temporary directory chain is safe here")
	}
	ex = gpgExec(colonFixture)
	opt := gnupgOptions(real, os.Geteuid(), ex)
	opt.OpenDir = nil
	assertForeign(t, RunGnuPG(context.Background(), opt), ex, unsafe)
}

func TestGnuPGKeyboxdHomes(t *testing.T) {
	home := gnupgHomeDir(t, 0o700)
	if err := os.Remove(filepath.Join(home, "pubring.kbx")); err != nil {
		t.Fatal(err)
	}
	ex := gpgExec(colonFixture)
	assertForeign(t, RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), ex)), ex, "keyboxd homes are not supported")
	if err := os.MkdirAll(filepath.Join(home, "public-keys.d"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "public-keys.d", "pubring.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	ex = gpgExec(colonFixture)
	assertForeign(t, RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), ex)), ex, "keyboxd keyring (public-keys.d/pubring.db) is not supported")
}

func TestGnuPGProgramMustBeTrusted(t *testing.T) {
	home := gnupgHomeDir(t, 0o700)
	for _, program := range []Program{ProgramGPG, ProgramGPGLocal} {
		available := map[Program]bool{ProgramGPGLocal: true}
		if program == ProgramGPG {
			available[ProgramGPG] = true
		}
		ex := &recordingExec{available: available, untrusted: map[Program]error{program: errors.New("/usr/local/bin is group- or other-writable")}, out: []byte(colonFixture)}
		res := RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), ex))
		if len(ex.calls) != 0 || res.Target == nil || len(res.Target.Errors) != 1 || res.Target.Errors[0].Code != codes.CodeUnsupported ||
			res.Target.Errors[0].Message != program.String()+" skipped: /usr/local/bin is group- or other-writable; gpg not run" {
			t.Fatalf("%s: calls %+v target %+v", program, ex.calls, res.Target)
		}
	}
	// /usr/bin/gpg stays the first choice; an untrusted fallback is not
	// consulted when it is present.
	ex := &recordingExec{available: map[Program]bool{ProgramGPG: true, ProgramGPGLocal: true}, untrusted: map[Program]error{ProgramGPGLocal: errors.New("bad")}, out: []byte(colonFixture)}
	RunGnuPG(context.Background(), gnupgOptions(home, os.Geteuid(), ex))
	if len(ex.calls) != 1 || ex.calls[0].program != ProgramGPG {
		t.Fatalf("calls %+v", ex.calls)
	}
}

func TestSystemProgramsAreTrustedOnThisHost(t *testing.T) {
	requireRootOwnedSystem(t)
	// The literal program paths are under /usr, so usrmerge links such as
	// /usr/sbin -> bin are followed and pass when root-owned.
	for _, p := range []Program{ProgramGPG, ProgramSSHD} {
		if !(SystemExec{}).Available(p) {
			t.Logf("%s not installed", p)
			continue
		}
		if err := (SystemExec{}).Trusted(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
}

func TestTrustedChain(t *testing.T) {
	dir := uint32(syscall.S_IFDIR | 0o755)
	ok := []discover.ChainStat{{Path: "/", Mode: dir}, {Path: "/usr", Mode: dir}, {Path: "/usr/local/bin/gpg", Mode: syscall.S_IFREG | 0o755}}
	if err := trustedChain(ok); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []discover.ChainStat{{Path: "/usr", Mode: dir, Uid: 1000}, {Path: "/usr", Mode: syscall.S_IFDIR | 0o775}, {Path: "/usr", Mode: syscall.S_IFDIR | 0o1777}} {
		if err := trustedChain([]discover.ChainStat{ok[0], bad, ok[2]}); err == nil || !strings.HasPrefix(err.Error(), "/usr ") {
			t.Errorf("%+v accepted: %v", bad, err)
		}
	}
	if err := trustedChain(nil); err == nil {
		t.Fatal("empty chain trusted")
	}
	// The real check walks from "/" on descriptors; a missing program
	// cannot be verified.
	if err := (SystemExec{}).Trusted(ProgramUnset); err == nil {
		t.Fatal("unset program trusted")
	}
	if !(SystemExec{}).Available(ProgramGPGLocal) {
		if err := (SystemExec{}).Trusted(ProgramGPGLocal); err == nil {
			t.Fatal("missing /usr/local/bin/gpg trusted")
		}
	}
}

// keyboxdProcesses counts keyboxd processes whose command line names dir.
func keyboxdProcesses(t *testing.T, dir string) int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Skipf("no /proc: %v", err)
	}
	n := 0
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err == nil && bytes.Contains(data, []byte("keyboxd")) && bytes.Contains(data, []byte(dir)) {
			n++
		}
	}
	return n
}

func dirListing(t *testing.T, dir string) string {
	t.Helper()
	var names []string
	_ = filepath.WalkDir(dir, func(p string, _ os.DirEntry, _ error) error {
		names = append(names, strings.TrimPrefix(p, dir))
		return nil
	})
	return strings.Join(names, ",")
}

// TestSystemGPGOnFixtureHomes runs the real /usr/bin/gpg, with the audit's
// exact argv and environment, on fixture homes holding an empty keybox (no
// real keyring): no file is created, a read-only home still lists, and a
// common.conf asking for keyboxd does not start the daemon. CI images
// without gnupg skip it.
func TestSystemGPGOnFixtureHomes(t *testing.T) {
	if !(SystemExec{}).Available(ProgramGPG) {
		t.Skip("/usr/bin/gpg is not installed")
	}
	requireRootOwnedSystem(t)
	for _, tc := range []struct {
		name     string
		mode     os.FileMode
		keyboxd  bool
		wantFail bool
	}{
		{"writable home", 0o700, false, false},
		{"read-only home", 0o500, false, false},
		{"common.conf use-keyboxd", 0o700, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "home", ".gnupg")
			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, "pubring.kbx"), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if tc.keyboxd {
				if err := os.WriteFile(filepath.Join(home, "common.conf"), []byte("use-keyboxd\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.Chmod(home, tc.mode); err != nil {
				t.Fatal(err)
			}
			defer os.Chmod(home, 0o700)
			real, err := filepath.EvalSymlinks(home)
			if err != nil {
				t.Fatal(err)
			}
			before := dirListing(t, real)
			opt := gnupgOptions(real, os.Geteuid(), nil)
			opt.Exec = SystemExec{}
			res := RunGnuPG(context.Background(), opt)
			if res.Target == nil {
				t.Fatalf("no target: %+v", res.Unchecked)
			}
			failed := len(res.Target.Errors) == 1 && res.Target.Errors[0].Code == codes.CodeExecFailed
			if failed != tc.wantFail || (!tc.wantFail && len(res.Target.Errors) != 0) {
				t.Fatalf("errors %+v", res.Target.Errors)
			}
			if after := dirListing(t, real); after != before {
				t.Fatalf("gpg changed the home: %q -> %q", before, after)
			}
			if n := keyboxdProcesses(t, real); n != 0 {
				t.Fatalf("%d keyboxd processes started", n)
			}
		})
	}
}
