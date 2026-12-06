// SPDX-License-Identifier: Apache-2.0
package local

import (
	"context"
	"errors"
	"io"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/discover"
	"github.com/WEBDEPLOY-Srl/pqgrade/discover/software"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/sshdconfig"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

const sshdMainConfig = sshdconfig.MainConfig

// SSHDTNeedsRoot is the exact refusal for --sshd-T in a non-root run.
const SSHDTNeedsRoot = "--sshd-T needs root; run under sudo"

// sshdArgs is the fixed argv of the effective-configuration dump.
var sshdArgs = []string{"-T"}

// packageOpener serves the dpkg and pacman readers through the path walk.
// Version detection is best effort, so failures are not recorded.
type packageOpener struct{ files discover.FileAccess }

func (o packageOpener) Open(p string, roots []string) io.ReadCloser {
	f, _, _, err := o.files.Open(p, roots)
	if err != nil || f == nil {
		return nil
	}
	return f
}

func (o packageOpener) ReadFile(p string, roots []string) []byte {
	f, _, _, err := o.files.Open(p, roots)
	if err != nil || f == nil {
		return nil
	}
	defer f.Close()
	data, err := discover.ReadBounded(f, discover.MaxConfigFileBytes)
	if err != nil {
		return nil
	}
	return data
}

func (o packageOpener) Glob(pattern string, roots []string) []string {
	return o.files.Glob(pattern, roots).Matches
}

// openSSHVersion reads the installed OpenSSH server version from the dpkg
// or pacman database.
func openSSHVersion(files discover.FileAccess) (sshdconfig.Version, bool) {
	op := packageOpener{files: files}
	pkgs, _, _ := software.DPKG(op, map[string]bool{"openssh-server": true})
	if len(pkgs) == 0 {
		pkgs, _ = software.Pacman(op, []string{"openssh"})
	}
	for _, p := range pkgs {
		if v, ok := sshdconfig.ParseVersion(p.Version); ok {
			return v, true
		}
	}
	return sshdconfig.Version{}, false
}

// hostKeyTypes reads the key type of each host key's public file.
func (a *auditor) hostKeyTypes(paths []string, glob string, explicit bool) []string {
	if glob != "" {
		paths = a.glob(glob)
	}
	var types []string
	seen := map[string]bool{}
	for _, p := range paths {
		data, ok := a.read(p, explicit)
		if !ok {
			continue
		}
		kt, ok := sshdconfig.PubKeyType(data)
		if !ok {
			a.fail(codes.CodeParseError, "%s: no public key line", p)
			continue
		}
		if !seen[kt] {
			seen[kt] = true
			types = append(types, kt)
		}
	}
	return types
}

func sanitizedUnparsed(in []sshdconfig.Unparsed) []sshdconfig.Unparsed {
	out := make([]sshdconfig.Unparsed, len(in))
	for i, u := range in {
		u.File = clean(u.File, maxPath)
		out[i] = u
	}
	return out
}

func sanitizedList(in []string) []string {
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = clean(s, maxLabel)
	}
	return out
}

// RunSSHDConfig audits an sshd configuration: it parses the main file and
// its Include files, derives the offered key exchange and host key
// algorithms and grades them with ssh.kex and ssh.hostkeys.
func RunSSHDConfig(ctx context.Context, opt Options) Result {
	a := newAuditor(opt, catalog.ToolSSHDConfig)
	main := a.opt.Path
	if main == "" {
		main = sshdMainConfig
	}
	if a.opt.SSHDT {
		return a.sshdT(ctx, main)
	}
	data, ok := a.read(main, true)
	if !ok {
		return a.entryFailed(main)
	}
	cfg := sshdconfig.Parse(source{a: a, entry: main, data: data}, main)
	if cfg.UnparsedOmitted > 0 {
		a.fail(codes.CodeParseError, "%s: %d further uninterpreted directives omitted", main, cfg.UnparsedOmitted)
	}
	if cfg.Incomplete {
		// An Include that could not be followed may hold the settings that
		// decide the offered lists: grade nothing that depends on them, and
		// report the uninterpreted lines (the Include among them).
		a.fail(codes.CodeParseError, "%s: configuration only partly read; %s and %s not graded", main, catalog.CheckSSHKEX, catalog.CheckSSHHostkeys)
		a.ungraded = true
		obs := sshdconfig.Observation{Unparsed: sanitizedUnparsed(cfg.Unparsed), UnparsedOmitted: cfg.UnparsedOmitted}
		return a.finish(a.newTarget(main), catalog.RunChecks(catalog.ToolSSHDConfig, catalog.Observations{catalog.ObservationLocal: obs}))
	}
	version, detected := openSSHVersion(a.opt.Files)
	row, used, selection := sshdconfig.DefaultsFor(version, detected)
	kex, kexExplicit, kexDefaults := sshdconfig.Effective(cfg.KexAlgorithms, row.KEX, sshdconfig.KnownKEX())
	hka, hkaExplicit, hkaDefaults := sshdconfig.Effective(cfg.HostKeyAlgorithms, row.HostKeyAlgorithms, sshdconfig.KnownHostKeyAlgorithms())
	paths, glob := sshdconfig.HostKeyPubPaths(cfg)
	types := a.hostKeyTypes(paths, glob, len(paths) > 0)
	obs := sshdconfig.Observation{
		DefaultsVersion: used, DetectedVersion: version, VersionDetected: detected, Selection: selection,
		Unparsed: sanitizedUnparsed(cfg.Unparsed), UnparsedOmitted: cfg.UnparsedOmitted, HostKeyTypes: sanitizedList(types),
	}
	if kexExplicit {
		obs.ExplicitDirectives = append(obs.ExplicitDirectives, sshdconfig.DirectiveKexAlgorithms)
	}
	if hkaExplicit {
		obs.ExplicitDirectives = append(obs.ExplicitDirectives, sshdconfig.DirectiveHostKeyAlgorithms)
	}
	if kexDefaults {
		obs.ListsFromDefaults = append(obs.ListsFromDefaults, sshdconfig.DirectiveKexAlgorithms)
	}
	if hkaDefaults {
		obs.ListsFromDefaults = append(obs.ListsFromDefaults, sshdconfig.DirectiveHostKeyAlgorithms)
	}
	return a.gradeSSHD(a.newTarget(main), obs, sanitizedList(kex), sanitizedList(sshdconfig.OfferedHostKeyAlgorithms(types, hka)), len(types) > 0)
}

// gradeSSHD runs the sshd-config checks. Without any readable host key
// public file the host key grade is withheld instead of reporting an empty
// offer.
func (a *auditor) gradeSSHD(t *report.Target, obs sshdconfig.Observation, kex, hostKeys []string, haveKeys bool) Result {
	findings := catalog.RunChecks(catalog.ToolSSHDConfig, catalog.Observations{
		catalog.ObservationLocal: obs,
		catalog.ObservationSSH:   sshprobe.Observation{KEXOffered: kex, HostKeysOffered: hostKeys},
	})
	if !haveKeys {
		a.fail(codes.CodeNotFound, "no readable SSH host key public file; host key algorithms not graded")
		kept := findings[:0]
		for _, f := range findings {
			if f.Check != catalog.CheckSSHHostkeys {
				kept = append(kept, f)
			}
		}
		findings = kept
	}
	return a.finish(t, findings)
}

// sshdT reads the effective configuration from "/usr/sbin/sshd -T". It is
// refused unless the effective uid is 0.
func (a *auditor) sshdT(ctx context.Context, main string) Result {
	t := a.newTarget(main)
	if !a.root {
		a.fail(codes.CodePermissionDenied, SSHDTNeedsRoot)
		return a.finish(t, nil)
	}
	if err := a.opt.Exec.Trusted(ProgramSSHD); err != nil {
		a.fail(codes.CodeUnsupported, "%s skipped: %v; not run", ProgramSSHD, err)
		return a.finish(t, nil)
	}
	out, err := checkOutput(a.opt.Exec.Run(ctx, ProgramSSHD, append([]string(nil), sshdArgs...)))
	var exitErr *ExitError
	switch {
	case errors.Is(err, ErrOutputTooLarge):
		a.fail(codes.CodeExecFailed, "%s -T: %v", ProgramSSHD, err)
		return a.finish(t, nil)
	case errors.As(err, &exitErr):
		a.fail(codes.CodeExecFailed, "%v", exitErr)
		return a.finish(t, nil)
	case err != nil:
		a.fail(codes.CodeExecFailed, "%s -T could not be run", ProgramSSHD)
		return a.finish(t, nil)
	}
	eff, ok := sshdconfig.ParseSSHDT(out)
	if !ok {
		a.fail(codes.CodeExecFailed, "%s -T output has no kexalgorithms or hostkeyalgorithms line", ProgramSSHD)
		return a.finish(t, nil)
	}
	var pubs []string
	for _, hk := range eff.HostKeys {
		pubs = append(pubs, hk+".pub")
	}
	types := a.hostKeyTypes(pubs, "", true)
	obs := sshdconfig.Observation{FromSSHDT: true, HostKeyTypes: sanitizedList(types)}
	return a.gradeSSHD(t, obs, sanitizedList(eff.KexAlgorithms), sanitizedList(sshdconfig.OfferedHostKeyAlgorithms(types, eff.HostKeyAlgorithms)), len(types) > 0)
}
