// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"errors"
	"path"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/caddyfile"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/jwks"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/wireguard"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/x509file"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

const (
	caddyfileName = "Caddyfile"
	jsonExt       = ".json"
)

// keyDirName is the closed set of conventional key directory names.
type keyDirName string

const privateKeyDir keyDirName = "private"

// RunWireGuard audits one WireGuard configuration. Only the presence and
// shape of each peer's PresharedKey are read; the buffer that held the file
// is cleared before the checks run.
func RunWireGuard(_ context.Context, opt Options) Result {
	a := newAuditor(opt, catalog.ToolWireGuardConfig)
	p := a.opt.Path
	data, ok := a.readSecret(p, true)
	if !ok {
		return a.entryFailed(p)
	}
	cfg := wireguard.Parse(data)
	wipe(data)
	for _, prob := range cfg.Problems {
		a.fail(codes.CodeParseError, "%s: line %d: %s", p, prob.Line, prob.Kind)
	}
	return a.finish(a.newTarget(p), catalog.RunChecks(catalog.ToolWireGuardConfig, catalog.Observations{
		catalog.ObservationLocal: wireguard.Summarize(cfg),
	}))
}

func sanitizedSites(in []caddyfile.Site) []caddyfile.Site {
	out := make([]caddyfile.Site, len(in))
	for i, s := range in {
		s.Label = clean(s.Label, maxLabel)
		s.Unknown = sanitizedList(s.Unknown)
		out[i] = s
	}
	return out
}

// RunCaddyfile audits a Caddyfile (with its imports and snippets) or a Caddy
// JSON configuration.
func RunCaddyfile(_ context.Context, opt Options) Result {
	a := newAuditor(opt, catalog.ToolCaddyfile)
	p := a.opt.Path
	data, ok := a.read(p, true)
	if !ok {
		return a.entryFailed(p)
	}
	var cfg caddyfile.Config
	if path.Ext(p) == jsonExt {
		cfg = caddyfile.ParseJSON(data, p)
	} else {
		cfg = caddyfile.Resolve(caddyfile.ParseCaddyfile(source{a: a, entry: p, data: data}, p))
	}
	for _, prob := range cfg.Problems {
		file := prob.File
		if file == "" {
			file = p
		}
		if prob.Line > 0 {
			a.fail(codes.CodeParseError, "%s: line %d: %s", file, prob.Line, prob.Kind)
		} else {
			a.fail(codes.CodeParseError, "%s: %s", file, prob.Kind)
		}
	}
	cfg.Sites = sanitizedSites(cfg.Sites)
	cfg.KeyTypePolicies = sanitizedSites(cfg.KeyTypePolicies)
	if cfg.Incomplete() {
		a.fail(codes.CodeParseError, "%s: configuration only partly read; %s not graded", p, catalog.CheckCaddyTLS)
	} else {
		a.withheld(p, cfg)
	}
	return a.finish(a.newTarget(p), catalog.RunChecks(catalog.ToolCaddyfile, catalog.Observations{catalog.ObservationLocal: cfg}))
}

// maxWithheld bounds the per-site errors for settings that cannot be
// resolved.
const maxWithheld = 32

// withheld reports every site dimension whose grade is withheld because a
// value cannot be resolved (labels are already sanitized).
func (a *auditor) withheld(p string, cfg caddyfile.Config) {
	var notes []string
	add := func(label string, d caddyfile.Directive) {
		notes = append(notes, label+": "+string(d))
	}
	for _, s := range cfg.Sites {
		if s.CurvesUnknown {
			add(s.Label, caddyfile.DirectiveCurves)
		}
		if s.ProtocolsUnknown {
			add(s.Label, caddyfile.DirectiveProtocols)
		}
	}
	for _, s := range cfg.KeyTypePolicies {
		if s.KeyTypeUnknown {
			add(s.Label, caddyfile.DirectiveKeyType)
		}
	}
	for i, n := range notes {
		if i == maxWithheld {
			a.fail(codes.CodeUnsupported, "%s: %d more settings with unresolved values not graded", p, len(notes)-maxWithheld)
			break
		}
		a.fail(codes.CodeUnsupported, "%s: %s has a value the audit cannot resolve; not graded", p, n)
	}
}

// gradeLeaf runs tls.certificate on a synthesized leaf and labels the
// findings with their source.
func (a *auditor) gradeLeaf(leaf *tlsprobe.Leaf, chain []string, extra map[catalog.EvidenceKey]any) []catalog.Finding {
	findings := catalog.RunChecks(a.tool, catalog.Observations{
		catalog.ObservationTLS: tlsprobe.Observation{Leaf: leaf, ChainKeyAlgorithms: chain},
	})
	for i := range findings {
		observed := map[string]any{}
		for k, v := range findings[i].Observed {
			observed[k] = v
		}
		for k, v := range extra {
			observed[string(k)] = v
		}
		findings[i].Observed = observed
	}
	return findings
}

// looksLikeKeyFile reports whether a path names a private key by
// convention, so that its sibling certificate is preferred before the key
// file is opened at all.
func looksLikeKeyFile(p string) bool {
	base := path.Base(p)
	return strings.HasSuffix(base, ".key") || strings.Contains(base, "privkey") || keyDirName(path.Base(path.Dir(p))) == privateKeyDir
}

// siblingCandidates lists where the certificate of a key file usually is.
func siblingCandidates(p string) []string {
	dir, base := path.Dir(p), path.Base(p)
	stem := strings.TrimSuffix(base, path.Ext(base))
	var out []string
	if strings.Contains(base, "privkey") {
		out = append(out, path.Join(dir, "cert.pem"), path.Join(dir, "fullchain.pem"))
	}
	for _, ext := range []string{catalog.CertificateExtCRT(), catalog.CertificateExtPEM(), catalog.CertificateExtCER()} {
		out = append(out, path.Join(dir, stem+ext))
	}
	if keyDirName(path.Base(dir)) == privateKeyDir {
		certs := path.Join(path.Dir(dir), "certs")
		out = append(out, path.Join(certs, stem+catalog.CertificateExtPEM()), path.Join(certs, stem+catalog.CertificateExtCRT()))
	}
	var kept []string
	for _, c := range out {
		if c != p {
			kept = append(kept, c)
		}
	}
	return kept
}

// sibling returns the first readable certificate next to a key file.
func (a *auditor) sibling(p string) (x509file.Certificates, string, bool) {
	for _, c := range siblingCandidates(p) {
		data, ok := a.readQuiet(c)
		if !ok {
			continue
		}
		certs, err := x509file.ParseCertificates(data)
		clear(data)
		if err == nil {
			return certs, c, true
		}
	}
	return x509file.Certificates{}, "", false
}

func (a *auditor) certificateTarget(p string, certs x509file.Certificates, from string) Result {
	t := a.newTarget(p)
	t.Observations.TLS = tlsprobe.Observation{Leaf: certs.Leaf, ChainKeyAlgorithms: certs.Chain}
	extra := map[catalog.EvidenceKey]any{catalog.EvidenceSource: string(catalog.CertificateSourceFile)}
	if from != "" {
		extra[catalog.EvidenceCertificateFile] = clean(from, maxPath)
	}
	if certs.Omitted > 0 {
		// Certificates past the cap were not read: a weaker key among them
		// would go unseen, so the chain grade is marked incomplete.
		file := p
		if from != "" {
			file = from
		}
		extra[catalog.EvidenceChainIncomplete] = true
		a.skip(file, report.UncheckedTruncated, "omitted "+itoa(certs.Omitted)+" certificates past the first 16; chain grading incomplete")
	}
	return a.finish(t, a.gradeLeaf(certs.Leaf, certs.Chain, extra))
}

// keyFallback grades a private key file when no certificate is available.
// Outside euid 0 the key is not decoded and the file is root_required.
func (a *auditor) keyFallback(p string, data []byte) Result {
	if !a.root {
		wipe(data)
		a.skip(p, report.UncheckedRootRequired, "private key files are decoded only at euid 0; "+rootRequiredHint)
		return Result{Unchecked: a.unchecked}
	}
	algorithm, label, err := x509file.PrivateKeyAlgorithm(data)
	wipe(data)
	t := a.newTarget(p)
	if err != nil {
		if label == "" {
			a.fail(codes.CodeUnsupported, "%s: private key algorithm not readable", p)
		} else {
			a.fail(codes.CodeUnsupported, "%s: %s: algorithm not readable", p, label)
		}
		return a.finish(t, nil)
	}
	leaf := &tlsprobe.Leaf{KeyAlgorithm: algorithm}
	return a.finish(t, a.gradeLeaf(leaf, nil, map[catalog.EvidenceKey]any{catalog.EvidenceSource: string(catalog.CertificateSourcePrivateKey)}))
}

// RunX509File audits a certificate file. A file named like a private key is
// replaced by its sibling certificate when one exists; otherwise, and only
// at euid 0, the key's algorithm identifier is decoded (decision 6).
func RunX509File(_ context.Context, opt Options) Result {
	a := newAuditor(opt, catalog.ToolX509File)
	p := a.opt.Path
	if looksLikeKeyFile(p) {
		if certs, from, ok := a.sibling(p); ok {
			return a.certificateTarget(p, certs, from)
		}
		if !a.root {
			a.skip(p, report.UncheckedRootRequired, "private key files are decoded only at euid 0; "+rootRequiredHint)
			return Result{Unchecked: a.unchecked}
		}
	}
	data, ok := a.readSecret(p, true)
	if !ok {
		return a.entryFailed(p)
	}
	if certs, err := x509file.ParseCertificates(data); err == nil {
		wipe(data)
		return a.certificateTarget(p, certs, "")
	}
	if _, key := x509file.PEMBlocks(data); key {
		if !looksLikeKeyFile(p) {
			if certs, from, ok := a.sibling(p); ok {
				wipe(data)
				return a.certificateTarget(p, certs, from)
			}
		}
		return a.keyFallback(p, data)
	}
	wipe(data)
	a.fail(codes.CodeParseError, "%s: no certificate or private key found", p)
	return a.finish(a.newTarget(p), nil)
}

// RunJWKSFile audits a JSON Web Key Set. The approved root is the file's own
// directory plus --allow-root.
func RunJWKSFile(_ context.Context, opt Options) Result {
	a := newAuditor(opt, catalog.ToolJWKSFile)
	p := a.opt.Path
	dir := path.Dir(p)
	// The file's own directory becomes an approved root only when it passes
	// the same safe-path rule as --allow-root.
	if _, err := a.opt.ValidateRoot(dir); err != nil {
		var unsafe *discover.UnsafeRootError
		var perr *discover.PathError
		switch {
		case errors.As(err, &unsafe):
			a.skip(p, report.UncheckedPathOutsideRoots, "unsafe "+string(catalog.ToolJWKSFile)+" directory: "+unsafe.Error())
		case errors.As(err, &perr):
			a.note(dir, perr.Reason, err, true)
		default:
			a.fail(codes.CodeUnsupported, "%s: directory cannot be validated", dir)
		}
		return a.entryFailed(p)
	}
	a.roots = append(a.roots, dir)
	data, ok := a.readSecret(p, true)
	if !ok {
		return a.entryFailed(p)
	}
	set, err := jwks.Parse(data)
	wipe(data)
	t := a.newTarget(p)
	if err != nil {
		a.fail(codes.CodeParseError, "%s: %v", p, err)
		return a.finish(t, nil)
	}
	var findings []catalog.Finding
	for _, k := range set.Keys {
		extra := map[catalog.EvidenceKey]any{catalog.EvidenceSource: string(catalog.CertificateSourceJWKS)}
		if k.KID != "" {
			extra[catalog.EvidenceKID] = clean(k.KID, maxLabel)
		}
		findings = append(findings, a.gradeLeaf(&tlsprobe.Leaf{KeyAlgorithm: k.Algorithm}, nil, extra)...)
	}
	if len(set.Ungradable) > 0 {
		a.fail(codes.CodeUnsupported, "%s: %d keys have no graded algorithm (indexes %s)", p, len(set.Ungradable), indexList(set.Ungradable))
	}
	if set.Omitted > 0 {
		a.skip(p, report.UncheckedTruncated, "omitted "+itoa(set.Omitted)+" keys")
	}
	return a.finish(t, findings)
}
