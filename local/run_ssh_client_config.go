// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"io/fs"
	"sort"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover/software"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/sshclientconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/sshdconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func init() { registerRunner(catalog.ToolSSHClientConfig, RunSSHClientConfig) }

// sshClientPackage is the dpkg package that carries the ssh client.
const sshClientPackage = "openssh-client"

// includeSubject names an included file in reports: the path is a value from
// the configuration and is not repeated.
const includeSubject = "included configuration"

// sshClientSource serves Include files to the parser under the shared
// aggregate work budget; every open and glob goes through the auditor's
// root-bound helpers.
type sshClientSource struct {
	a      *auditor
	budget *configBudget
}

func (s sshClientSource) ReadFile(p string, limit int64) ([]byte, error) {
	if limit <= 0 {
		return nil, sshclientconfig.ErrBudget
	}
	data, ok, reason := s.a.readConfigInclude(p, limit)
	switch {
	case ok:
		return data, nil
	case reason == discover.ReasonNotFound:
		return nil, fs.ErrNotExist
	case reason == discover.ReasonTruncated:
		return nil, sshclientconfig.ErrBudget
	}
	return nil, sshclientconfig.ErrUnreadable
}

func (s sshClientSource) Glob(pattern string) ([]string, error) {
	res := s.a.globWithConfigBudget(pattern, s.budget)
	if res.Err != nil && res.Reason != discover.ReasonNotFound {
		s.a.note(includeSubject, res.Reason, res.Err, false)
	}
	if res.Truncated {
		s.a.skip(includeSubject, report.UncheckedTruncated, res.TruncatedDetail)
		return nil, sshclientconfig.ErrBudget
	}
	if res.Err != nil && res.Reason != discover.ReasonNotFound {
		return nil, sshclientconfig.ErrUnreadable
	}
	matches := append([]string(nil), res.Matches...)
	sort.Strings(matches)
	return matches, nil
}

// openSSHClientVersion reads the installed OpenSSH client version from the
// dpkg or pacman database. Detection is best effort.
func openSSHClientVersion(files discover.FileAccess) (sshdconfig.Version, bool) {
	op := packageOpener{files: files}
	pkgs, _, _ := software.DPKG(op, map[string]bool{sshClientPackage: true})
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

func sanitizedClientUnparsed(in []sshclientconfig.Unparsed) []sshclientconfig.Unparsed {
	out := make([]sshclientconfig.Unparsed, len(in))
	for i, u := range in {
		u.File = clean(u.File, maxPath)
		out[i] = u
	}
	return out
}

// RunSSHClientConfig audits the system-wide OpenSSH client configuration: it
// parses the main file and its Include files, derives the key exchange and
// host key algorithms ssh proposes for every connection and grades them with
// ssh.kex and ssh.hostkeys.
func RunSSHClientConfig(_ context.Context, opt Options) Result {
	a := newAuditor(opt, catalog.ToolSSHClientConfig)
	main := a.opt.Path
	explicit := a.opt.Source == report.TargetSourceArgument
	if main == "" {
		main, explicit = sshclientconfig.MainConfig, true
	}
	data, ok := a.read(main, explicit)
	if !ok {
		return a.entryFailed(main)
	}
	cfg := sshclientconfig.Parse(sshClientSource{a: a, budget: &configBudget{}}, main, data)
	obs := sshclientconfig.Observation{
		Unparsed: sanitizedClientUnparsed(cfg.Unparsed), Unresolved: sanitizedClientUnparsed(cfg.Unresolved),
		UnparsedOmitted: cfg.UnparsedOmitted, BlocksIgnored: cfg.BlocksIgnored, SettingsIgnored: cfg.SettingsIgnored,
	}
	if cfg.UnparsedOmitted > 0 {
		a.fail(codes.CodeParseError, "%s: %d further uninterpreted directives omitted", main, cfg.UnparsedOmitted)
	}
	if cfg.Incomplete {
		// An Include that could not be followed may hold the settings that
		// decide the proposal lists: grade nothing that depends on them.
		a.fail(codes.CodeParseError, "%s: configuration only partly read; %s and %s not graded", main, catalog.CheckSSHKEX, catalog.CheckSSHHostkeys)
		a.ungraded = true
		return a.finish(a.newTarget(main), catalog.RunChecks(catalog.ToolSSHClientConfig, catalog.Observations{catalog.ObservationLocal: obs}))
	}
	version, detected := openSSHClientVersion(a.opt.Files)
	serverRow, used, selection := sshdconfig.DefaultsFor(version, detected)
	row := sshclientconfig.ClientDefaults(serverRow)
	obs.DefaultsVersion, obs.DetectedVersion, obs.VersionDetected, obs.Selection = used, version, detected, selection

	var withheld []catalog.CheckID
	var kex, hka []string
	if cfg.KexUnresolved {
		withheld = append(withheld, catalog.CheckSSHKEX)
		a.fail(codes.CodeParseError, "%s: KexAlgorithms value is not plain text; %s not graded", main, catalog.CheckSSHKEX)
	} else {
		var explicitList, fromDefaults bool
		kex, explicitList, fromDefaults = sshdconfig.Effective(cfg.KexAlgorithms, row.KEX, sshdconfig.KnownKEX())
		obs.Record(sshclientconfig.DirectiveKexAlgorithms, explicitList, fromDefaults)
	}
	if cfg.HostKeyUnresolved {
		withheld = append(withheld, catalog.CheckSSHHostkeys)
		a.fail(codes.CodeParseError, "%s: HostKeyAlgorithms value is not plain text; %s not graded", main, catalog.CheckSSHHostkeys)
	} else {
		var explicitList, fromDefaults bool
		hka, explicitList, fromDefaults = sshdconfig.Effective(cfg.HostKeyAlgorithms, row.HostKeyAlgorithms, sshdconfig.KnownHostKeyAlgorithms())
		obs.Record(sshclientconfig.DirectiveHostKeyAlgorithms, explicitList, fromDefaults)
	}
	a.ungraded = len(withheld) > 0
	findings := catalog.RunChecks(catalog.ToolSSHClientConfig, catalog.Observations{
		catalog.ObservationLocal: obs,
		catalog.ObservationSSH:   sshprobe.Observation{KEXOffered: sanitizedList(kex), HostKeysOffered: sanitizedList(hka)},
	})
	kept := findings[:0]
	for _, f := range findings {
		if !hasCheck(withheld, f.Check) {
			kept = append(kept, f)
		}
	}
	return a.finish(a.newTarget(main), kept)
}

func hasCheck(list []catalog.CheckID, id catalog.CheckID) bool {
	for _, c := range list {
		if c == id {
			return true
		}
	}
	return false
}
