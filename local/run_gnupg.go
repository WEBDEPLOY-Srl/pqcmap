// SPDX-License-Identifier: Apache-2.0
package local

import (
	"context"
	"errors"
	"path"
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/discover"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/gnupg"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

const (
	rootRequiredHint = discover.RootRequiredHint
	gnupgHomeEnv     = "GNUPGHOME"
	gnupgDirName     = ".gnupg"
)

func itoa(n int) string { return strconv.Itoa(n) }

func indexList(xs []int) string {
	const shown = 16
	parts := make([]string, 0, shown+1)
	for i, x := range xs {
		if i == shown {
			parts = append(parts, "+"+itoa(len(xs)-shown)+" more")
			break
		}
		parts = append(parts, itoa(x))
	}
	return strings.Join(parts, ", ")
}

// gnupgArgs returns the fixed argv of the keyring listing; the home goes on
// the command line, never through the environment. --no-options keeps
// gpg.conf out (photo viewers, key retrieval); --no-autostart keeps gpg from
// starting gpg-agent or keyboxd (common.conf, which --no-options does not
// cover, can ask for keyboxd); --trust-model always makes the listing need
// no trustdb, so none is created and a read-only home lists.
func gnupgArgs(home string) []string {
	return []string{"--batch", "--no-tty", "--no-options", "--no-autostart", "--trust-model", "always", "--no-auto-check-trustdb", "--with-colons", "--homedir", home, "--list-keys"}
}

// keyringFiles are the public keyring names gpg reads from a home; a home
// without either is not listed, so that gpg never creates one.
var keyringFiles = []string{"pubring.kbx", "pubring.gpg"}

// keyboxdDatabase is the keyring of a home that uses keyboxd; that layout
// is not supported (gpg would need the daemon).
const keyboxdDatabase = "public-keys.d/pubring.db"

// gnupgHome returns the candidate home: $GNUPGHOME when set, else the
// .gnupg directory of the passwd home of the effective uid ($HOME is never
// consulted).
func (a *auditor) gnupgHome(euid int) (string, string) {
	if env := a.opt.Getenv(gnupgHomeEnv); env != "" {
		return env, ""
	}
	home, err := a.opt.LookupHome(euid)
	if err != nil || home == "" {
		return "", "no passwd entry for uid " + itoa(euid)
	}
	return path.Join(home, gnupgDirName), ""
}

// opens reports whether a file under the home opens through the path walk.
// Nothing is read from it.
func (a *auditor) opens(p string, roots []string) bool {
	f, _, _, err := a.opt.Files.Open(p, roots)
	if err == nil && f != nil {
		_ = f.Close()
		return true
	}
	return false
}

// keyringDetail is empty when the home holds a supported public keyring and
// otherwise says why the home is not listed.
func (a *auditor) keyringDetail(home string, roots []string) string {
	for _, name := range keyringFiles {
		if a.opens(path.Join(home, name), roots) {
			return ""
		}
	}
	if a.opens(path.Join(home, keyboxdDatabase), roots) {
		return "keyboxd keyring (" + keyboxdDatabase + ") is not supported"
	}
	return "no public keyring (pubring.kbx or pubring.gpg; keyboxd homes are not supported)"
}

// unsafeAncestor checks one ancestor of the home: it must be owned by root
// or, outside euid 0, by the euid, and must not be group- or other-writable
// (which also rejects sticky world-writable directories such as /tmp).
func unsafeAncestor(c discover.ChainStat, euid int) string {
	if c.Uid != 0 && (euid == 0 || c.Uid != uint32(euid)) {
		return c.Path + " is owned by uid " + strconv.FormatUint(uint64(c.Uid), 10)
	}
	if c.Mode&0o022 != 0 {
		return c.Path + " is group- or other-writable"
	}
	return ""
}

func (a *auditor) foreign(subject, detail string) Result {
	a.skip(subject, report.UncheckedForeignKeyring, detail)
	return Result{Unchecked: a.unchecked}
}

// RunGnuPG audits the effective user's own keyring. The home is opened with
// OpenDirChainUnderRoots as its own approved root (plus --allow-root, for
// homes under a symlinked /home). It must be a directory owned by the euid
// with no group or other write bit, and every component the walk opened on
// the way, from "/" down, must be owned by root (or, outside euid 0, by the
// euid) and must not be group- or other-writable, so that no other account
// can swap the home before gpg opens it by name. Anything else is
// foreign_keyring and gpg is not run.
func RunGnuPG(ctx context.Context, opt Options) Result {
	a := newAuditor(opt, catalog.ToolGnuPGKeyring)
	euid := a.opt.Privilege.EUID()
	candidate, why := a.gnupgHome(euid)
	if candidate == "" {
		return a.foreign("GnuPG home", why)
	}
	if !strings.HasPrefix(candidate, "/") {
		return a.foreign(candidate, "not an absolute path")
	}
	candidate = path.Clean(candidate)
	roots := append([]string{candidate}, a.opt.AllowRoots...)
	d, chain, reason, err := a.opt.OpenDir(candidate, roots)
	if err != nil || d == nil {
		detail := pathDetail(err)
		switch {
		case reason == discover.ReasonNotFound:
			detail = "not found"
		case reason == discover.ReasonNotRegularFile:
			detail = "not a directory"
		case detail == "" && reason != discover.ReasonNone:
			detail = string(reason)
		case detail == "":
			detail = "cannot be opened"
		}
		return a.foreign(candidate, detail)
	}
	_ = d.Close()
	if len(chain) == 0 {
		return a.foreign(candidate, "no component stats")
	}
	st := chain[len(chain)-1]
	switch {
	case st.Uid != uint32(euid):
		return a.foreign(candidate, "not owned by uid "+itoa(euid))
	case st.Mode&0o022 != 0:
		return a.foreign(candidate, "group- or other-writable")
	}
	for _, c := range chain[:len(chain)-1] {
		if detail := unsafeAncestor(c, euid); detail != "" {
			return a.foreign(candidate, detail)
		}
	}
	if detail := a.keyringDetail(candidate, roots); detail != "" {
		return a.foreign(candidate, detail)
	}
	t := a.newTarget(candidate)
	var program Program
	switch {
	case a.opt.Exec.Available(ProgramGPG):
		program = ProgramGPG
	case a.opt.Exec.Available(ProgramGPGLocal):
		program = ProgramGPGLocal
	default:
		a.fail(codes.CodeNotFound, "gpg not found at %s or %s", ProgramGPG, ProgramGPGLocal)
		return a.finish(t, nil)
	}
	// The program is run only when it and every directory above it are
	// root-owned and not group- or other-writable.
	if err := a.opt.Exec.Trusted(program); err != nil {
		a.fail(codes.CodeUnsupported, "%s skipped: %v; gpg not run", program, err)
		return a.finish(t, nil)
	}
	out, err := checkOutput(a.opt.Exec.Run(ctx, program, gnupgArgs(candidate)))
	var exitErr *ExitError
	switch {
	case errors.Is(err, ErrOutputTooLarge):
		a.fail(codes.CodeExecFailed, "%s: %v", program, err)
		return a.finish(t, nil)
	case errors.As(err, &exitErr):
		a.fail(codes.CodeExecFailed, "%v", exitErr)
		out = exitErr.Output
	case err != nil:
		a.fail(codes.CodeExecFailed, "%s could not be run", program)
		return a.finish(t, nil)
	}
	listing := gnupg.Parse(out)
	wipe(out)
	if listing.Malformed > 0 {
		a.fail(codes.CodeParseError, "%s: %d malformed key records", program, listing.Malformed)
	}
	if listing.Omitted > 0 {
		a.skip(candidate, report.UncheckedTruncated, "omitted "+itoa(listing.Omitted)+" keys")
	}
	return a.finish(t, catalog.RunChecks(catalog.ToolGnuPGKeyring, catalog.Observations{catalog.ObservationLocal: listing}))
}
