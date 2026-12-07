// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqcmap/local"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

const (
	CommandAudit CommandName = "audit"
	FlagSSHDT    FlagName    = "sshd-T"
)

func init() {
	register(CommandAudit, "audit one local configuration, keyring or key file", func(prog string, args []string, out, errOut io.Writer) int {
		return runAudit(prog, args, out, errOut, defaultAuditDeps())
	}, auditUsage)
	for _, tool := range sortedAuditTools() {
		registerScanner(catalog.AuditScheme(tool), 0, auditScanner(tool))
	}
}

func sortedAuditTools() []catalog.ToolID {
	tools := make([]catalog.ToolID, 0, len(local.Runners))
	for tool := range local.Runners {
		tools = append(tools, tool)
	}
	sort.Slice(tools, func(i, j int) bool { return tools[i] < tools[j] })
	return tools
}

// auditDeps are the process-facing dependencies of the audit command.
type auditDeps struct {
	privilege discover.Privilege
	files     discover.FileAccess
	exec      local.Exec
	runners   map[catalog.ToolID]local.Runner
	// validateRoot accepts an operator directory (--allow-root, the jwks
	// file's directory) or explains why not.
	validateRoot func(string) (string, error)
	abs          func(string) (string, error)
	getenv       func(string) string
	lookupHome   func(int) (string, error)
	openDir      func(string, []string) (*os.File, []discover.ChainStat, discover.Reason, error)
}

func defaultAuditDeps() auditDeps {
	return auditDeps{
		privilege:    discover.SystemPrivilege{},
		files:        discover.WalkAccess{},
		exec:         local.SystemExec{},
		runners:      local.Runners,
		validateRoot: discover.ValidateOperatorRoot,
		abs:          filepath.Abs,
	}
}

type auditFlagOptions struct {
	format, out, profile, failOn *string
	allowRoots                   stringList
	sshdT                        *bool
}

func newAuditFlagSet(prog string) (*flag.FlagSet, *auditFlagOptions) {
	fs := flagSet(string(CommandAudit), fmt.Sprintf("usage: %s %s TOOL [PATH] [flags]\ntools: %s", prog, CommandAudit, auditToolList()))
	o := &auditFlagOptions{}
	o.format = fs.String(string(FlagFormat), string(FormatAuto), fmt.Sprintf("output format: %s or %s", FormatText, FormatJSON))
	o.out = fs.String(string(FlagOut), "", "write report to file")
	o.profile = fs.String(string(FlagProfile), string(catalog.Pragmatic), fmt.Sprintf("grading profile: %s or %s", catalog.Pragmatic, catalog.CNSA))
	o.failOn = fs.String(string(FlagFailOn), string(catalog.Fail), fmt.Sprintf("exit 1 on %s or %s", catalog.Fail, catalog.Warn))
	fs.Var(&o.allowRoots, string(FlagAllowRoot), "additional approved root directory (repeatable)")
	o.sshdT = fs.Bool(string(FlagSSHDT), false, fmt.Sprintf("%s: read the effective configuration from /usr/sbin/sshd -T (euid 0 only)", catalog.ToolSSHDConfig))
	return fs, o
}

func auditToolList() string {
	names := make([]string, 0, len(local.Runners))
	for _, tool := range sortedAuditTools() {
		names = append(names, string(tool))
	}
	return strings.Join(names, ", ")
}

func auditUsage(prog string, w io.Writer) {
	fs, _ := newAuditFlagSet(prog)
	fs.SetOutput(w)
	fs.Usage()
}

// parseInterleaved parses flags that may follow the positional arguments.
func parseInterleaved(fs *flag.FlagSet, args []string, out, errOut io.Writer) ([]string, error) {
	var positional []string
	for {
		if err := parseFlags(fs, args, out, errOut); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return positional, nil
		}
		positional = append(positional, rest[0])
		args = rest[1:]
	}
}

// operatorPath validates an operator-supplied PATH: no ".." component and
// no NUL byte; a relative path is made absolute against the working
// directory.
func operatorPath(raw string, abs func(string) (string, error)) (string, error) {
	if raw == "" || strings.IndexByte(raw, 0) >= 0 {
		return "", fmt.Errorf("invalid path %q", sanitize.Remote([]byte(raw), maxErrorText))
	}
	for _, c := range strings.Split(raw, "/") {
		if c == ".." {
			return "", fmt.Errorf("invalid path %q: contains ..", sanitize.Remote([]byte(raw), maxErrorText))
		}
	}
	if filepath.IsAbs(raw) {
		return filepath.Clean(raw), nil
	}
	p, err := abs(raw)
	if err != nil {
		return "", fmt.Errorf("invalid path %q", sanitize.Remote([]byte(raw), maxErrorText))
	}
	return p, nil
}

func runAudit(prog string, args []string, out, errOut io.Writer, deps auditDeps) int {
	fs, o := newAuditFlagSet(prog)
	positional, err := parseInterleaved(fs, args, out, errOut)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	format, ferr := ParseOutputFormat(*o.format)
	profile, perr := catalog.ParseProfile(*o.profile)
	failOn, oerr := catalog.ParseOutcome(*o.failOn)
	if ferr != nil || (format != FormatAuto && format != FormatText && format != FormatJSON) || perr != nil || oerr != nil || (failOn != catalog.Fail && failOn != catalog.Warn) {
		fmt.Fprintf(errOut, "invalid %s options\n", CommandAudit)
		return 2
	}
	if len(positional) == 0 || len(positional) > 2 {
		auditUsage(prog, errOut)
		return 2
	}
	tool, err := catalog.ParseToolID(positional[0])
	runner, ok := deps.runners[tool]
	if err != nil || !ok {
		fmt.Fprintf(errOut, "unknown audit tool %q; tools: %s\n", sanitize.Remote([]byte(positional[0]), maxErrorText), auditToolList())
		return 2
	}
	if *o.sshdT && tool != catalog.ToolSSHDConfig {
		fmt.Fprintf(errOut, "--%s applies to %s only\n", FlagSSHDT, catalog.ToolSSHDConfig)
		return 2
	}
	if *o.sshdT && len(positional) == 2 {
		fmt.Fprintf(errOut, "--%s reads the effective configuration of %s and takes no PATH\n", FlagSSHDT, local.ProgramSSHD)
		return 2
	}
	if *o.sshdT && deps.privilege.EUID() != 0 {
		fmt.Fprintln(errOut, local.SSHDTNeedsRoot)
		return 2
	}
	var pathArg string
	if len(positional) == 2 {
		if tool == catalog.ToolGnuPGKeyring {
			fmt.Fprintf(errOut, "%s takes no PATH: it audits the effective user's own keyring\n", tool)
			return 2
		}
		p, err := operatorPath(positional[1], deps.abs)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return 2
		}
		pathArg = p
	} else if tool == catalog.ToolJWKSFile {
		fmt.Fprintf(errOut, "%s needs PATH\n", tool)
		return 2
	}
	r := report.New(profile, version, commit)
	r.Privilege = discover.Tier(deps.privilege)
	if runtime.GOOS != "linux" {
		r.Unchecked = []report.Unchecked{discover.NewUnchecked(report.UncheckedKindPlatform, runtime.GOOS, report.UncheckedUnsupportedPlatform, "local audits use the Linux path walk")}
		r.Recount()
		if code := writeDiscoveryReport(r, format, *o.out, out, errOut); code != 0 {
			return code
		}
		return 3
	}
	var allowRoots []string
	for _, dir := range o.allowRoots {
		clean, err := deps.validateRoot(dir)
		if err != nil {
			fmt.Fprintln(errOut, allowRootError(dir, err))
			return 2
		}
		allowRoots = append(allowRoots, clean)
	}
	if tool == catalog.ToolJWKSFile {
		dir := filepath.Dir(pathArg)
		if _, err := deps.validateRoot(dir); err != nil {
			var unsafe *discover.UnsafeRootError
			if errors.As(err, &unsafe) {
				fmt.Fprintf(errOut, "unsafe %s directory %s: %v\n", tool, sanitize.Remote([]byte(dir), maxErrorText), unsafe)
			} else {
				fmt.Fprintf(errOut, "%s directory %s: %s\n", tool, sanitize.Remote([]byte(dir), maxErrorText), sanitize.Remote([]byte(err.Error()), maxErrorText))
			}
			return 2
		}
	}
	opt := local.Options{
		AllowRoots: allowRoots, Profile: profile, Privilege: deps.privilege, Files: deps.files, Exec: deps.exec,
		SSHDT: *o.sshdT, DocURL: checkDocURL, Getenv: deps.getenv, LookupHome: deps.lookupHome, OpenDir: deps.openDir,
		ValidateRoot: deps.validateRoot,
	}
	var entries []string
	switch {
	case pathArg != "":
		entries = []string{pathArg}
		opt.Source = report.TargetSourceArgument
	case tool == catalog.ToolGnuPGKeyring:
		entries = []string{""}
	default:
		var skipped []report.Unchecked
		entries, skipped = local.DefaultEntries(tool, opt)
		r.Unchecked = append(r.Unchecked, skipped...)
	}
	ctx := context.Background()
	var certificatePaths []string
	for _, entry := range entries {
		opt.Path = entry
		res := runner(ctx, opt)
		r.Unchecked = append(r.Unchecked, res.Unchecked...)
		certificatePaths = append(certificatePaths, res.CertificatePaths...)
		if res.Target != nil {
			r.Targets = append(r.Targets, *res.Target)
		}
	}
	certificateTargets, certificateUnchecked := runCertificateReferences(ctx, certificatePaths, opt)
	r.Targets = append(r.Targets, certificateTargets...)
	r.Unchecked = append(r.Unchecked, certificateUnchecked...)
	r.Unchecked = discover.CapUnchecked(r.Unchecked)
	r.Recount()
	if code := writeDiscoveryReport(r, format, *o.out, out, errOut); code != 0 {
		return code
	}
	return scanExitCode(r, failOn)
}

// auditRun carries the state check shares with the audit scanners: the
// approved operator roots, the privilege, the file layer and the unchecked
// entries the audits report.
type auditRun struct {
	mu           sync.Mutex
	allowRoots   []string
	privilege    discover.Privilege
	files        discover.FileAccess
	unchecked    []report.Unchecked
	dropped      map[string]bool
	certificates []string
}

func (r *auditRun) addCertificates(paths []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.certificates = append(r.certificates, paths...)
}

func (r *auditRun) certificatePaths() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	seen := map[string]bool{}
	paths := make([]string, 0, len(r.certificates))
	for _, p := range r.certificates {
		if !seen[p] {
			seen[p] = true
			paths = append(paths, p)
		}
	}
	sort.Strings(paths)
	return paths
}

func excludeAuditedCertificatePaths(paths []string, targets []report.Target) []string {
	seen := map[string]bool{}
	for _, target := range targets {
		if target.Tool == catalog.ToolX509File {
			seen[target.Address] = true
		}
	}
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func runCertificateReferences(ctx context.Context, paths []string, opt local.Options) ([]report.Target, []report.Unchecked) {
	seen := map[string]bool{}
	unique := make([]string, 0, len(paths))
	for _, p := range paths {
		if !seen[p] {
			seen[p] = true
			unique = append(unique, p)
		}
	}
	sort.Strings(unique)
	var unchecked []report.Unchecked
	if len(unique) > 64 {
		omitted := len(unique) - 64
		unchecked = append(unchecked, discover.NewUnchecked(report.UncheckedKindFile, "configuration certificate references", report.UncheckedTruncated, fmt.Sprintf("%d certificate references omitted past the cap of 64", omitted)))
		unique = unique[:64]
	}
	runner := local.Runners[catalog.ToolX509File]
	var targets []report.Target
	for _, p := range unique {
		opt.Path = p
		opt.Source = report.TargetSourceArgument
		res := runner(ctx, opt)
		unchecked = append(unchecked, res.Unchecked...)
		if res.Target != nil {
			targets = append(targets, *res.Target)
		}
	}
	return targets, unchecked
}

type auditRunKey struct{}

func (r *auditRun) add(entries []report.Unchecked) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.unchecked = append(r.unchecked, entries...)
}

// drop marks the placeholder target of an audit that produced no target.
func (r *auditRun) drop(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.dropped == nil {
		r.dropped = map[string]bool{}
	}
	r.dropped[id] = true
}

// apply removes the placeholders of audits without a target and merges the
// audits' unchecked entries into the report's list.
func (r *auditRun) apply(targets []report.Target, unchecked []report.Unchecked) ([]report.Target, []report.Unchecked) {
	r.mu.Lock()
	dropped := r.dropped
	r.mu.Unlock()
	kept := make([]report.Target, 0, len(targets))
	for _, t := range targets {
		if t.Verdict == "" && dropped[t.ID] {
			continue
		}
		kept = append(kept, t)
	}
	return kept, mergeUnchecked(unchecked, r.collected())
}

func (r *auditRun) collected() []report.Unchecked {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]report.Unchecked(nil), r.unchecked...)
}

// mergeUnchecked appends the audits' unchecked entries that discovery has
// not already reported (the same file can be blocked for both) and keeps
// the list within the schema cap.
func mergeUnchecked(base, extra []report.Unchecked) []report.Unchecked {
	if len(extra) == 0 {
		return base
	}
	type key struct {
		kind    report.UncheckedKind
		subject string
		reason  report.UncheckedReason
	}
	seen := map[key]bool{}
	for _, u := range base {
		seen[key{u.Kind, u.Subject, u.Reason}] = true
	}
	out := append([]report.Unchecked(nil), base...)
	for _, u := range extra {
		k := key{u.Kind, u.Subject, u.Reason}
		if !seen[k] {
			seen[k] = true
			out = append(out, u)
		}
	}
	return discover.CapUnchecked(out)
}

// prepareAudits drops audit candidates that are read as part of another
// entry (drop-ins, imports, host key files) and returns a context that
// gives the audit scanners the run's roots, privilege and file layer.
func prepareAudits(ctx context.Context, targets []targetArg, allowRoots []string, privilege discover.Privilege, files discover.FileAccess) ([]targetArg, context.Context, *auditRun) {
	run := &auditRun{allowRoots: allowRoots, privilege: privilege, files: files}
	out := targets[:0:0]
	for _, t := range targets {
		if strings.HasPrefix(string(t.scheme), string(catalog.SchemeAuditPrefix)) && !local.IsEntry(catalog.ToolIDForScheme(t.scheme), t.address) {
			continue
		}
		out = append(out, t)
	}
	return out, context.WithValue(ctx, auditRunKey{}, run), run
}

// auditScanner adapts a local runner to the scanner registry.
func auditScanner(tool catalog.ToolID) scanner {
	return auditScannerWith(tool, local.Runners[tool])
}

// auditScannerWith runs one audit for check. Its unchecked entries go to the
// check report. When the runner produced no target (the file could only be
// listed as unchecked: root_required, symlink_escape, foreign_keyring ...),
// the scanner returns a placeholder that auditRun.apply removes, so the
// file stays an unchecked entry and never becomes an error target.
func auditScannerWith(tool catalog.ToolID, runner local.Runner) scanner {
	return func(ctx context.Context, t targetArg, o scanOptions) report.Target {
		run, _ := ctx.Value(auditRunKey{}).(*auditRun)
		if run == nil {
			run = &auditRun{}
		}
		opt := local.Options{
			Path: t.address, AllowRoots: run.allowRoots, Profile: o.profile, Privilege: run.privilege, Files: run.files,
			Host: t.host, Source: t.source, DocURL: checkDocURL,
		}
		res := runner(ctx, opt)
		run.add(res.Unchecked)
		run.addCertificates(res.CertificatePaths)
		if res.Target != nil {
			return *res.Target
		}
		run.drop(t.raw)
		return report.Target{ID: t.raw, Tool: tool}
	}
}
