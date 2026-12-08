// SPDX-License-Identifier: Apache-2.0

// Package local runs the local configuration audits: sshd-config,
// wireguard-config, caddyfile, gnupg-keyring, x509-file and jwks-file. Every
// file is opened through the discover path helpers (OpenUnderRoots,
// OpenDirUnderRoots, GlobUnderRoots) with the tool's approved roots plus
// --allow-root; this package has no file-open code of its own. It is the
// only package that may run external programs (gpg and, on request, sshd -T),
// each from a literal path.
package local

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path"
	"strconv"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	_ "github.com/WEBDEPLOY-Srl/pqcmap/checks"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// Options configure one audit run of one entry.
type Options struct {
	// Path is the entry to audit. Runners other than RunGnuPG require it;
	// DefaultEntries lists a tool's default entries.
	Path       string
	AllowRoots []string
	Profile    catalog.Profile
	Privilege  discover.Privilege
	Files      discover.FileAccess
	Exec       Exec
	// SSHDT reads the effective sshd configuration from "sshd -T"
	// (euid 0 only) instead of parsing the files.
	SSHDT  bool
	Host   *string
	Source report.TargetSource
	// DocURL returns the documentation link of a finding.
	DocURL func(catalog.CheckID, catalog.Reason) string
	// Getenv, LookupHome and OpenDir locate the GnuPG home; nil selects
	// os.Getenv, the passwd entry of the uid and
	// discover.OpenDirChainUnderRoots, whose per-component stats the
	// ownership check of the whole chain uses.
	Getenv     func(string) string
	LookupHome func(uid int) (string, error)
	OpenDir    func(path string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error)
	// ValidateRoot accepts an operator directory used as an approved root
	// (the jwks-file directory); nil selects discover.ValidateOperatorRoot.
	ValidateRoot func(dir string) (string, error)
}

// Result is the outcome of one audit entry. Target is nil when the entry
// could not be examined at all; Unchecked then says why.
type Result struct {
	Target              *report.Target
	Unchecked           []report.Unchecked
	CertificatePaths    []string
	CertificatesOutside int
}

// Runner audits one entry.
type Runner func(context.Context, Options) Result

// Runners maps every local audit tool to its runner.
var Runners = map[catalog.ToolID]Runner{}

func registerRunner(tool catalog.ToolID, runner Runner) {
	if runner == nil {
		panic("nil local runner: " + string(tool))
	}
	if _, exists := Runners[tool]; exists {
		panic("duplicate local runner: " + string(tool))
	}
	for _, registered := range catalog.Default.Tools {
		if registered.ID == tool && registered.Kind == catalog.KindLocal {
			Runners[tool] = runner
			return
		}
	}
	panic("runner registered for non-local tool: " + string(tool))
}

// Bounds of report strings, matching the schema.
const (
	maxPath    = 4096
	maxMessage = 256
	maxLabel   = 253
	// RootOnlyDetail ends the detail of a RootOnly glob a non-root run did
	// not attempt.
	rootOnlyDetail = "read only at euid 0; " + discover.RootRequiredHint
)

func (o *Options) defaults() {
	if o.Privilege == nil {
		o.Privilege = discover.SystemPrivilege{}
	}
	if o.Files == nil {
		o.Files = discover.WalkAccess{}
	}
	if o.Exec == nil {
		o.Exec = SystemExec{}
	}
	if o.Profile == "" {
		o.Profile = catalog.Pragmatic
	}
	if o.Getenv == nil {
		o.Getenv = os.Getenv
	}
	if o.LookupHome == nil {
		o.LookupHome = passwdHome
	}
	if o.OpenDir == nil {
		o.OpenDir = discover.OpenDirChainUnderRoots
	}
	if o.ValidateRoot == nil {
		o.ValidateRoot = discover.ValidateOperatorRoot
	}
}

// passwdHome returns the home directory of uid from the passwd database. It
// never consults $HOME. Without cgo os/user reads /etc/passwd; with cgo it
// follows NSS (docs/audits.md).
func passwdHome(uid int) (string, error) {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return "", err
	}
	return u.HomeDir, nil
}

func toolRoots(tool catalog.ToolID) []string {
	for _, t := range catalog.Default.Tools {
		if t.ID == tool {
			return t.Detection.Roots
		}
	}
	return nil
}

func toolDetection(tool catalog.ToolID) catalog.Detection {
	for _, t := range catalog.Default.Tools {
		if t.ID == tool {
			return t.Detection
		}
	}
	return catalog.Detection{}
}

// auditor collects the target, its errors and the unchecked entries of one
// entry.
type auditor struct {
	opt       Options
	tool      catalog.ToolID
	roots     []string
	root      bool
	unchecked []report.Unchecked
	errors    []report.Error
	// ungraded marks a target whose grades were withheld (a partly read
	// configuration); its verdict is error even when informational
	// findings remain.
	ungraded bool
}

func newAuditor(opt Options, tool catalog.ToolID) *auditor {
	opt.defaults()
	roots := append(append([]string{}, toolRoots(tool)...), opt.AllowRoots...)
	return &auditor{opt: opt, tool: tool, roots: roots, root: opt.Privilege.EUID() == 0}
}

func clean(p string, max int) string { return sanitize.Remote([]byte(p), max) }

func (a *auditor) fail(code codes.ErrorCode, format string, args ...any) {
	a.errors = append(a.errors, report.Error{Stage: codes.StageAudit, Code: code, Message: clean(fmt.Sprintf(format, args...), maxMessage)})
}

func (a *auditor) skip(subject string, reason report.UncheckedReason, detail string) {
	a.unchecked = append(a.unchecked, discover.NewUnchecked(report.UncheckedKindFile, subject, reason, detail))
}

func pathDetail(err error) string {
	var perr *discover.PathError
	if errors.As(err, &perr) {
		return perr.Detail
	}
	return ""
}

// note records why a file could not be opened. Explicit entries report
// not_found as an error; included and globbed files skip it silently.
func (a *auditor) note(p string, reason discover.Reason, err error, explicit bool) {
	switch reason {
	case discover.ReasonNotFound:
		if explicit {
			a.fail(codes.CodeNotFound, "%s: not found", p)
		}
		return
	case discover.ReasonRootRequired:
		if a.root {
			a.fail(codes.CodePermissionDenied, "%s: permission denied", p)
			return
		}
	case discover.ReasonNone:
		if errors.Is(err, discover.ErrInvalidPath) {
			a.fail(codes.CodeNotFound, "%s: invalid path", p)
			return
		}
		a.fail(codes.CodeUnsupported, "%s: cannot be read", p)
		return
	}
	u, ok := reason.Unchecked()
	if !ok {
		a.fail(codes.CodeUnsupported, "%s: cannot be read", p)
		return
	}
	detail := pathDetail(err)
	if u == report.UncheckedPathOutsideRoots && detail == "" {
		allowRoot := path.Dir(p)
		if allowRoot == "." {
			if cwd, getwdErr := os.Getwd(); getwdErr == nil {
				allowRoot = path.Clean(cwd)
			} else {
				allowRoot = "current working directory"
			}
		}
		detail = "not under an approved root; pass --allow-root " + allowRoot
	}
	a.skip(p, u, detail)
}

// read opens p through the path walk and reads at most 1 MiB.
func (a *auditor) read(p string, explicit bool) ([]byte, bool) {
	f, _, reason, err := a.opt.Files.Open(p, a.roots)
	if err != nil || f == nil {
		a.note(p, reason, err, explicit)
		return nil, false
	}
	defer f.Close()
	data, err := discover.ReadBounded(f, discover.MaxConfigFileBytes)
	if err != nil {
		var tooLarge *discover.ErrTooLarge
		if errors.As(err, &tooLarge) {
			a.fail(codes.CodeParseError, "%s: %v", p, err)
		} else {
			a.fail(codes.CodeUnsupported, "%s: cannot be read", p)
		}
		return nil, false
	}
	return data, true
}

// readSecret reads a file that may hold key material (a WireGuard
// configuration, a private key, a JWKS) into one preallocated buffer, so no
// reallocation leaves copies behind. The caller wipes the result.
func (a *auditor) readSecret(p string, explicit bool) ([]byte, bool) {
	f, _, reason, err := a.opt.Files.Open(p, a.roots)
	if err != nil || f == nil {
		a.note(p, reason, err, explicit)
		return nil, false
	}
	defer f.Close()
	data, err := readOnce(f, discover.MaxConfigFileBytes)
	if err != nil {
		var tooLarge *discover.ErrTooLarge
		if errors.As(err, &tooLarge) {
			a.fail(codes.CodeParseError, "%s: %v", p, err)
		} else {
			a.fail(codes.CodeUnsupported, "%s: cannot be read", p)
		}
		return nil, false
	}
	return data, true
}

// readOnce reads at most max bytes into a single buffer of max+1 bytes:
// byte max+1 means the input is too large. The buffer is cleared on every
// failure; on success the caller owns it (wipe clears all of it).
func readOnce(r io.Reader, max int) ([]byte, error) {
	buf := make([]byte, max+1)
	n, err := io.ReadFull(r, buf)
	switch {
	case n > max:
		clear(buf)
		return nil, &discover.ErrTooLarge{Max: int64(max)}
	case err == nil, errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return buf[:n], nil
	}
	clear(buf)
	return nil, err
}

// wipe clears a buffer returned by readOnce, including its unused capacity.
func wipe(b []byte) { clear(b[:cap(b)]) }

// readQuiet reads a best-effort companion file (a sibling certificate) and
// records nothing when it cannot be opened.
func (a *auditor) readQuiet(p string) ([]byte, bool) {
	f, _, _, err := a.opt.Files.Open(p, a.roots)
	if err != nil || f == nil {
		return nil, false
	}
	defer f.Close()
	data, err := discover.ReadBounded(f, discover.MaxConfigFileBytes)
	if err != nil {
		return nil, false
	}
	return data, true
}

// glob expands a pattern through GlobUnderRoots and records blocked
// directories and truncation.
func (a *auditor) glob(pattern string) []string {
	matches, _ := a.globComplete(pattern)
	return matches
}

// globComplete is glob that also reports whether the expansion was complete
// (no blocked directory, no truncation, a valid pattern).
func (a *auditor) globComplete(pattern string) ([]string, bool) {
	res := a.opt.Files.Glob(pattern, a.roots)
	complete := (res.Err == nil || res.Reason == discover.ReasonNotFound) && !res.Truncated
	if res.Err != nil {
		if res.Err.Reason == discover.ReasonNone && errors.Is(res.Err.Err, discover.ErrBadPattern) {
			a.fail(codes.CodeUnsupported, "%s: invalid pattern", pattern)
		} else {
			a.note(res.Err.Component, res.Reason, res.Err, false)
		}
	}
	if res.Truncated {
		a.skip(pattern, report.UncheckedTruncated, res.TruncatedDetail)
	}
	return res.Matches, complete
}

// source adapts the auditor to the parsers: the entry's own content is
// served from memory, every other file is read as a secondary file.
type source struct {
	a     *auditor
	entry string
	data  []byte
}

// errUnreadable marks an included file that exists but could not be read;
// errIncomplete a glob whose expansion was blocked or truncated. The
// auditor has already recorded why.
var (
	errUnreadable = errors.New("file could not be read")
	errIncomplete = errors.New("glob expansion incomplete")
)

func (s source) ReadFile(p string) ([]byte, error) {
	if p == s.entry {
		return s.data, nil
	}
	f, _, reason, err := s.a.opt.Files.Open(p, s.a.roots)
	if err != nil || f == nil {
		s.a.note(p, reason, err, false)
		if reason == discover.ReasonNotFound {
			return nil, fs.ErrNotExist
		}
		return nil, errUnreadable
	}
	defer f.Close()
	data, err := discover.ReadBounded(f, discover.MaxConfigFileBytes)
	if err != nil {
		var tooLarge *discover.ErrTooLarge
		if errors.As(err, &tooLarge) {
			s.a.fail(codes.CodeParseError, "%s: %v", p, err)
		} else {
			s.a.fail(codes.CodeUnsupported, "%s: cannot be read", p)
		}
		return nil, errUnreadable
	}
	return data, nil
}

func (s source) Glob(pattern string) ([]string, error) {
	matches, complete := s.a.globComplete(pattern)
	if !complete {
		return matches, errIncomplete
	}
	return matches, nil
}

func (a *auditor) newTarget(p string) *report.Target {
	name := clean(p, maxPath)
	return &report.Target{
		ID: discover.AuditTargetID(a.tool, name), Tool: a.tool, Address: name, Name: name, Host: a.opt.Host, Source: a.opt.Source,
		Verdict: catalog.Pass, Findings: []report.Finding{}, Observations: report.Observations{}, Errors: []report.Error{},
	}
}

// finish converts the findings with the profile's outcomes and anchors,
// attaches the collected errors and sets the verdict.
func (a *auditor) finish(t *report.Target, findings []catalog.Finding) Result {
	t.AppendFindings(findings, a.opt.Profile, a.opt.DocURL)
	t.Errors = append(t.Errors, a.errors...)
	if len(t.Errors) > 0 && (len(t.Findings) == 0 || a.ungraded) {
		t.Verdict = catalog.Error
	}
	return Result{Target: t, Unchecked: a.unchecked}
}

// entryFailed ends an entry that could not be read: an error target for
// errors, no target when only unchecked entries were recorded.
func (a *auditor) entryFailed(p string) Result {
	if len(a.errors) == 0 {
		return Result{Unchecked: a.unchecked}
	}
	return a.finish(a.newTarget(p), nil)
}

// DefaultEntries lists the files a tool audits when no PATH is given:
// ConfigFiles literals and globs in every tier, RootOnly globs only at
// euid 0. A non-root run reports each RootOnly glob as root_required.
func DefaultEntries(tool catalog.ToolID, opt Options) ([]string, []report.Unchecked) {
	a := newAuditor(opt, tool)
	d := toolDetection(tool)
	var out []string
	add := func(globs []string) {
		for _, g := range globs {
			if !IsEntry(tool, g) {
				continue
			}
			if discover.CheckPattern(g) == nil && !hasMeta(g) {
				out = append(out, g)
				continue
			}
			out = append(out, a.glob(g)...)
		}
	}
	add(d.ConfigFiles)
	if a.root {
		add(d.RootOnly)
	} else {
		for _, g := range d.RootOnly {
			if IsEntry(tool, g) {
				a.skip(g, report.UncheckedRootRequired, rootOnlyDetail)
			}
		}
	}
	return out, a.unchecked
}

func hasMeta(p string) bool {
	for _, c := range p {
		switch c {
		case '*', '?', '[', '\\':
			return true
		}
	}
	return false
}

// IsEntry reports whether a discovered file is an audit entry of its tool.
// Drop-in and imported files and SSH host key files are read as part of their
// main configuration, not on their own.
func IsEntry(tool catalog.ToolID, p string) bool {
	base := path.Base(p)
	switch tool {
	case catalog.ToolSSHDConfig:
		return p == sshdMainConfig
	case catalog.ToolCaddyfile:
		return base == caddyfileName || path.Ext(base) == jsonExt
	case catalog.ToolNginxConfig:
		return p == "/etc/nginx/nginx.conf"
	case catalog.ToolApacheConfig:
		return p == "/etc/apache2/apache2.conf" || p == "/etc/httpd/conf/httpd.conf"
	case catalog.ToolHAProxyConfig:
		return p == "/etc/haproxy/haproxy.cfg"
	case catalog.ToolOpenSSLCNF:
		return p == "/etc/ssl/openssl.cnf" || p == "/etc/pki/tls/openssl.cnf" || p == catalog.ConfigRootOpenSSLBackend()
	case catalog.ToolPostfixConfig:
		return p == "/etc/postfix/main.cf"
	case catalog.ToolSSHClientConfig:
		return p == "/etc/ssh/ssh_config"
	case catalog.ToolDovecotConfig:
		return p == catalog.ConfigRootDovecot()+"/dovecot.conf"
	}
	return true
}
