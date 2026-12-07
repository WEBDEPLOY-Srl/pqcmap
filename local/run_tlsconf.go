// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"path"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type configParser func([]byte, string) (tlsconf.Observation, []tlsconf.Include, error)

var tlsconfParsers = map[tlsconf.Software]configParser{}

func registerTLSConfParser(software tlsconf.Software, parse configParser) {
	if parse == nil || tlsconfParsers[software] != nil {
		panic("invalid or duplicate TLS configuration parser")
	}
	tlsconfParsers[software] = parse
}

func init() {
	for _, registration := range []struct {
		tool     catalog.ToolID
		software tlsconf.Software
	}{
		{catalog.ToolNginxConfig, tlsconf.SoftwareNginx},
		{catalog.ToolApacheConfig, tlsconf.SoftwareApache},
		{catalog.ToolHAProxyConfig, tlsconf.SoftwareHAProxy},
		{catalog.ToolOpenSSLCNF, tlsconf.SoftwareOpenSSL},
	} {
		tool, software := registration.tool, registration.software
		registerRunner(tool, func(ctx context.Context, opt Options) Result {
			parse := tlsconfParsers[software]
			if parse == nil {
				parse = func(data []byte, section string) (tlsconf.Observation, []tlsconf.Include, error) {
					return tlsconf.ParseConfigWithSystemDefault(data, software, section)
				}
			}
			return runTLSConf(ctx, opt, tool, software, parse)
		})
	}
}

type configBudget struct {
	bytes, files, directives, lines int
	seen                            map[string]bool
	entry, base                     string
}

func runTLSConf(_ context.Context, opt Options, tool catalog.ToolID, software tlsconf.Software, parse configParser) Result {
	a := newAuditor(opt, tool)
	entry := a.opt.Path
	raw, ok := a.read(entry, a.opt.Source == report.TargetSourceArgument)
	if !ok {
		return a.entryFailed(entry)
	}
	budget := configBudget{bytes: len(raw), files: 1, seen: map[string]bool{entry: true}, entry: entry, base: path.Dir(entry)}
	inheritedSystemDefault := ""
	if software == tlsconf.SoftwareOpenSSL && strings.HasSuffix(entry, "/crypto-policies/back-ends/opensslcnf.config") {
		inheritedSystemDefault = tlsconf.OpenSSLStandaloneSystemDefault
	}
	obs, err := parseTree(a, entry, raw, software, parse, &budget, 0, tlsconf.ScopeGlobal, inheritedSystemDefault)
	if err != nil {
		obs.Complete = false
		a.fail(codes.CodeParseError, "%s: configuration parse incomplete; grades withheld", entry)
		a.ungraded = true
	}
	if !obs.Complete {
		a.ungraded = true
	}
	if software == tlsconf.SoftwareOpenSSL && obs.OpenSSLSystemDefaultRef != "" && !obs.OpenSSLSystemDefaultSeen {
		obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveOpenSSLConf)
		obs.GroupsSource = tlsconf.ValueExplicit
		obs.VersionSrc = tlsconf.ValueExplicit
	}
	if software == tlsconf.SoftwareNginx && obs.ServerContexts > 1 || (software == tlsconf.SoftwareApache || software == tlsconf.SoftwareHAProxy) && obs.ServerContexts > 1 {
		if obs.ServerGroupsSet {
			obs.Unresolved = appendDirective(obs.Unresolved, obs.ServerGroupDirective)
			obs.GroupsSource = tlsconf.ValueExplicit
			obs.GroupsScope = tlsconf.ScopeServer
		}
		if obs.ServerVersionsSet {
			obs.Unresolved = appendDirective(obs.Unresolved, obs.ServerVersionDirective)
			obs.VersionSrc = tlsconf.ValueExplicit
			obs.VersionScope = tlsconf.ScopeServer
		}
	}
	if software == tlsconf.SoftwareHAProxy {
		for _, certPath := range obs.CertPaths {
			listed, complete := listHAProxyCertificateDirectory(a, certPath, &budget)
			obs.CertPaths = append(obs.CertPaths, listed...)
			if !complete {
				obs.Complete = false
				a.ungraded = true
			}
		}
	}
	x509Roots := append(x509FileRoots(), opt.AllowRoots...)
	certificatePaths, outsideCertificatePaths := referencedCertificatePaths(obs.CertPaths, x509Roots)
	obs.CertificatesOutsideRoots = outsideCertificatePaths
	for _, parameterFile := range obs.DHParamPaths {
		if budget.seen[parameterFile] {
			continue
		}
		if budget.files >= 128 {
			obs.Complete = false
			obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveDHParameters)
			a.ungraded = true
			a.fail(codes.CodeParseError, "configuration file budget exceeded; grades withheld")
			continue
		}
		budget.seen[parameterFile] = true
		budget.files++
		data, ok, _ := a.readConfigInclude(parameterFile, int64((1<<20)-budget.bytes))
		if !ok {
			obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveDHParameters)
			continue
		}
		budget.bytes += len(data)
		if budget.bytes > 1<<20 {
			obs.Complete = false
			obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveDHParameters)
			a.ungraded = true
			a.fail(codes.CodeParseError, "configuration byte budget exceeded; grades withheld")
			continue
		}
		bits, parseErr := dhParameterBits(data)
		if parseErr != nil {
			obs.Unparsed = appendUniqueDirectives(obs.Unparsed, tlsconf.DirectiveDHParameters)
			continue
		}
		if obs.DHParamBits == 0 || bits < obs.DHParamBits {
			obs.DHParamBits = bits
		}
	}
	if obs.GroupsSource == "" {
		obs.GroupsSource = tlsconf.ValueDefault
		obs.GroupsScope = obs.Scope
	}
	if obs.VersionSrc == "" {
		obs.VersionSrc = tlsconf.ValueDefault
		obs.VersionScope = obs.Scope
	}
	if software == tlsconf.SoftwareOpenSSL {
		if obs.GroupsSource == tlsconf.ValueDefault {
			obs.GroupsSource = tlsconf.ValueSystemDefault
			obs.GroupsScope = tlsconf.ScopeSystemDefault
		}
		if obs.VersionSrc == tlsconf.ValueDefault {
			obs.VersionSrc = tlsconf.ValueSystemDefault
			obs.VersionScope = tlsconf.ScopeSystemDefault
		}
		if obs.Scope == tlsconf.ScopeGlobal {
			obs.Scope = tlsconf.ScopeSystemDefault
		}
	}
	switch software {
	case tlsconf.SoftwareNginx:
		obs.DefaultBasis = tlsconf.DefaultNginxOldestSupported
	case tlsconf.SoftwareApache:
		obs.DefaultBasis = tlsconf.DefaultApacheBuildDependent
	case tlsconf.SoftwareHAProxy:
		obs.DefaultBasis = tlsconf.DefaultHAProxy32MinTLS12
	case tlsconf.SoftwareOpenSSL:
		obs.DefaultBasis = tlsconf.DefaultOpenSSLNoSystemDefault
	}
	findings := catalog.RunChecks(tool, catalog.Observations{catalog.ObservationLocal: obs})
	result := a.finish(a.newTarget(entry), findings)
	result.CertificatePaths = certificatePaths
	result.CertificatesOutside = outsideCertificatePaths
	return result
}

func x509FileRoots() []string {
	for _, tool := range catalog.Default.Tools {
		if tool.ID == catalog.ToolX509File {
			return append([]string(nil), tool.Detection.Roots...)
		}
	}
	return nil
}

func referencedCertificatePaths(paths, roots []string) ([]string, int) {
	seen := map[string]bool{}
	var out []string
	outside := 0
	for _, value := range paths {
		clean := path.Clean(value)
		inside := false
		for _, root := range roots {
			base := path.Clean(root)
			if clean == base || strings.HasPrefix(clean, strings.TrimSuffix(base, "/")+"/") {
				inside = true
				break
			}
		}
		if !inside {
			outside++
			continue
		}
		if seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
	}
	return out, outside
}

func listHAProxyCertificateDirectory(a *auditor, p string, budget *configBudget) ([]string, bool) {
	dir, _, reason, err := a.opt.OpenDir(p, append(x509FileRoots(), a.opt.AllowRoots...))
	if err != nil || dir == nil {
		if reason != discover.ReasonNotRegularFile && reason != discover.ReasonNotFound {
			a.note("HAProxy certificate directory", reason, nil, false)
		}
		return nil, true
	}
	defer dir.Close()
	entries, readErr := dir.ReadDir(33)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		a.skip("HAProxy certificate directory", report.UncheckedTruncated, "directory could not be listed for certificate handoff")
		return nil, true
	}
	budget.files++
	if len(entries) > 32 || budget.files+len(entries) > 128 {
		budget.files += len(entries)
		a.skip("HAProxy certificate directory", report.UncheckedTruncated, "certificate handoff capped; TLS grades retained")
		return nil, true
	}
	budget.files += len(entries)
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		ext := strings.ToLower(path.Ext(entry.Name()))
		if ext == ".crt" || ext == ".pem" || ext == ".cer" || ext == ".der" {
			paths = append(paths, path.Join(p, entry.Name()))
		}
	}
	return paths, true
}

func parseTree(a *auditor, current string, raw []byte, software tlsconf.Software, parse configParser, budget *configBudget, depth int, inheritedScope tlsconf.Scope, inheritedSystemDefault string) (tlsconf.Observation, error) {
	obs, includes, err := parse(raw, inheritedSystemDefault)
	if err != nil {
		return obs, err
	}
	if software == tlsconf.SoftwareApache && depth > 0 && obs.ServerContexts > 0 {
		obs.ServerContexts--
	}
	if inheritedScope != tlsconf.ScopeGlobal {
		if obs.Scope == tlsconf.ScopeGlobal {
			obs.Scope = inheritedScope
		}
		if obs.GroupsScope == tlsconf.ScopeGlobal {
			obs.GroupsScope = inheritedScope
		}
		if obs.VersionScope == tlsconf.ScopeGlobal {
			obs.VersionScope = inheritedScope
		}
		if obs.DHParamScope == tlsconf.ScopeGlobal {
			obs.DHParamScope = inheritedScope
		}
		if software == tlsconf.SoftwareNginx && inheritedScope == tlsconf.ScopeServer {
			if obs.GroupsSource != "" {
				obs.ServerGroupsSet = true
			}
			if obs.VersionSrc != "" {
				obs.ServerVersionsSet = true
			}
		}
	}
	if obs.ServerRoot != "" {
		root := obs.ServerRoot
		if !strings.HasPrefix(root, "/") {
			root = path.Join(budget.base, root)
		}
		budget.base = path.Clean(root)
	}
	base := relativeIncludeBase(current, budget.entry, software, budget.base)
	if obs.CRTBase != "" && !strings.HasPrefix(obs.CRTBase, "/") {
		obs.CRTBase = path.Join(base, obs.CRTBase)
	}
	if obs.CABase != "" && !strings.HasPrefix(obs.CABase, "/") {
		obs.CABase = path.Join(base, obs.CABase)
	}
	for i, p := range obs.CertPaths {
		if !strings.HasPrefix(p, "/") {
			certBase := base
			if software == tlsconf.SoftwareHAProxy && obs.CRTBase != "" {
				certBase = obs.CRTBase
			}
			obs.CertPaths[i] = path.Join(certBase, p)
		}
	}
	for i, p := range obs.CAPaths {
		if !strings.HasPrefix(p, "/") {
			caBase := base
			if software == tlsconf.SoftwareHAProxy && obs.CABase != "" {
				caBase = obs.CABase
			}
			obs.CAPaths[i] = path.Join(caBase, p)
		}
	}
	obs.CertPaths = append(obs.CertPaths, obs.CAPaths...)
	for i, p := range obs.DHParamPaths {
		if !strings.HasPrefix(p, "/") {
			obs.DHParamPaths[i] = path.Join(base, p)
		}
	}
	budget.directives += obs.DirectiveCount
	budget.lines += obs.LineCount
	if budget.directives > 10000 || budget.lines > 10000 {
		obs.Complete = false
		return obs, errors.New("configuration work budget exceeded")
	}
	if depth > 4 {
		obs.Complete = false
		obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveInclude)
		a.ungraded = true
		a.fail(codes.CodeParseError, "configuration include depth exceeded; grades withheld")
		return obs, nil
	}
	for _, include := range includes {
		optional := include.Optional
		pattern := include.Path
		patternHasMeta := strings.ContainsAny(pattern, "*?[")
		if !strings.HasPrefix(pattern, "/") {
			pattern = path.Join(relativeIncludeBase(current, budget.entry, software, obs.ServerRoot), pattern)
		}
		var paths []string
		if patternHasMeta {
			result := a.opt.Files.Glob(pattern, a.roots)
			paths = result.Matches
			complete := (result.Err == nil || result.Reason == discover.ReasonNotFound) && !result.Truncated
			if software == tlsconf.SoftwareNginx && result.Err == nil && !result.Truncated {
				complete = true
			}
			if !complete {
				obs.Complete = false
				obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveInclude)
				a.ungraded = true
				if result.Err != nil {
					a.note("included configuration", result.Reason, nil, false)
				}
				if result.Truncated {
					a.skip("included configuration", report.UncheckedTruncated, "include expansion truncated")
				}
				a.fail(codes.CodeParseError, "configuration include expansion incomplete; grades withheld")
				continue
			}
		} else {
			paths = []string{pattern}
		}
		if len(paths) == 0 {
			if optional || software == tlsconf.SoftwareNginx && patternHasMeta {
				continue
			}
			obs.Complete = false
			obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveInclude)
			a.ungraded = true
			a.fail(codes.CodeParseError, "configuration include missing; grades withheld")
			continue
		}
		remaining := 128 - budget.files
		if len(paths) > remaining {
			obs.Complete = false
			obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveInclude)
			a.ungraded = true
			a.fail(codes.CodeParseError, "configuration file budget exceeded; grades withheld")
			if remaining < 0 {
				remaining = 0
			}
			paths = paths[:remaining]
		}
		for _, file := range paths {
			if budget.seen[file] {
				continue
			}
			if budget.files >= 128 {
				obs.Complete = false
				obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveInclude)
				a.ungraded = true
				a.fail(codes.CodeParseError, "configuration file budget exceeded; grades withheld")
				continue
			}
			budget.seen[file] = true
			budget.files++
			child, ok, reason := a.readConfigInclude(file, int64((1<<20)-budget.bytes))
			if !ok {
				if include.Optional && reason == discover.ReasonNotFound {
					continue
				}
				obs.Complete = false
				obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveInclude)
				a.ungraded = true
				a.fail(codes.CodeParseError, "configuration include unavailable; grades withheld")
				continue
			}
			budget.bytes += len(child)
			if budget.bytes > 1<<20 {
				obs.Complete = false
				obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveInclude)
				a.ungraded = true
				a.fail(codes.CodeParseError, "configuration byte budget exceeded; grades withheld")
				continue
			}
			childSystemDefault := obs.OpenSSLSystemDefaultRef
			if childSystemDefault == "" {
				childSystemDefault = inheritedSystemDefault
			}
			other, childErr := parseTree(a, file, child, software, parse, budget, depth+1, include.Scope, childSystemDefault)
			if childErr != nil {
				obs.Complete = false
				obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveInclude)
				a.ungraded = true
				a.fail(codes.CodeParseError, "included configuration parse incomplete; grades withheld")
				continue
			}
			mergeObservation(&obs, other)
		}
	}
	return obs, nil
}

func relativeIncludeBase(current, entry string, software tlsconf.Software, configured string) string {
	switch software {
	case tlsconf.SoftwareNginx:
		return path.Dir(entry)
	case tlsconf.SoftwareApache:
		if configured != "" {
			return configured
		}
		if strings.HasPrefix(entry, "/etc/apache2/") {
			return "/etc/apache2"
		}
		if strings.HasPrefix(entry, "/etc/httpd/") {
			return "/etc/httpd"
		}
	}
	return path.Dir(current)
}

func (a *auditor) readConfigInclude(file string, remaining int64) ([]byte, bool, discover.Reason) {
	f, _, reason, err := a.opt.Files.Open(file, a.roots)
	if err != nil || f == nil {
		a.note("included configuration", reason, nil, false)
		return nil, false, reason
	}
	defer f.Close()
	data, err := discover.ReadBounded(f, remaining)
	if err != nil {
		return nil, false, discover.ReasonNone
	}
	return data, true, discover.ReasonNone
}

func appendDirective(values []tlsconf.Directive, value tlsconf.Directive) []tlsconf.Directive {
	for _, old := range values {
		if old == value {
			return values
		}
	}
	return append(values, value)
}

func mergeObservation(dst *tlsconf.Observation, src tlsconf.Observation) {
	if src.OpenSSLSystemDefaultRef != "" {
		dst.OpenSSLSystemDefaultRef = src.OpenSSLSystemDefaultRef
	}
	if src.CRTBase != "" {
		dst.CRTBase = src.CRTBase
	}
	if src.CABase != "" {
		dst.CABase = src.CABase
	}
	if src.ServerRoot != "" {
		dst.ServerRoot = src.ServerRoot
	}
	dst.OpenSSLSystemDefaultSeen = dst.OpenSSLSystemDefaultSeen || src.OpenSSLSystemDefaultSeen
	dst.ServerContexts += src.ServerContexts
	if src.ServerGroupsSet {
		dst.ServerGroupsSet = true
		if src.ServerGroupDirective != "" {
			dst.ServerGroupDirective = src.ServerGroupDirective
		}
	}
	if src.ServerVersionsSet {
		dst.ServerVersionsSet = true
		if src.ServerVersionDirective != "" {
			dst.ServerVersionDirective = src.ServerVersionDirective
		}
	}
	if !src.Complete {
		dst.Complete = false
	}
	if (src.GroupsSource == tlsconf.ValueExplicit || src.GroupsSource == tlsconf.ValueSystemDefault) && (dst.GroupsSource == "" || tlsconf.ScopeCanOverride(dst.GroupsScope, src.GroupsScope)) {
		dst.Groups = src.Groups
		dst.GroupsSource = src.GroupsSource
		dst.GroupsScope = src.GroupsScope
		dst.UnknownGroups = src.UnknownGroups
		dst.Scope = src.Scope
	}
	if src.MinVersion != "" && (dst.MinVersion == "" || tlsconf.ScopeCanOverride(dst.VersionScope, src.VersionScope)) {
		dst.MinVersion = src.MinVersion
		dst.VersionScope = src.VersionScope
		dst.VersionSrc = src.VersionSrc
		dst.Scope = src.Scope
	}
	if src.DHParamScope != "" && (dst.DHParamScope == "" || tlsconf.ScopeCanOverride(dst.DHParamScope, src.DHParamScope)) {
		dst.DHParamScope = src.DHParamScope
	}
	dst.CertPaths = append(dst.CertPaths, src.CertPaths...)
	dst.CAPaths = append(dst.CAPaths, src.CAPaths...)
	dst.DHParamPaths = append(dst.DHParamPaths, src.DHParamPaths...)
	dst.Unresolved = appendUniqueDirectives(dst.Unresolved, src.Unresolved...)
	dst.Unparsed = appendUniqueDirectives(dst.Unparsed, src.Unparsed...)
}

func dhParameterBits(data []byte) (int, error) {
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "DH PARAMETERS" {
		return 0, errors.New("DH parameters are not PEM encoded")
	}
	var params struct {
		Prime              *big.Int
		Generator          *big.Int
		PrivateValueLength *big.Int `asn1:"optional"`
	}
	rest, err := asn1.Unmarshal(block.Bytes, &params)
	if err != nil || len(rest) != 0 || params.Prime == nil || params.Prime.Sign() <= 0 {
		return 0, errors.New("invalid DH parameters")
	}
	return params.Prime.BitLen(), nil
}

func appendUniqueDirectives(dst []tlsconf.Directive, values ...tlsconf.Directive) []tlsconf.Directive {
	for _, v := range values {
		found := false
		for _, old := range dst {
			if old == v {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, v)
		}
	}
	return dst
}
