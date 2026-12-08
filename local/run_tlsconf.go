// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type configParser func([]byte, string, string) (tlsconf.Observation, []tlsconf.Include, error)
type configParserSetup func(*auditor, string, []byte, *configBudget, configParser) (configParser, error)

var (
	errConfigIncludeDepth       = errors.New("configuration include depth cap exceeded")
	errConfigLineContinuation   = errors.New("configuration line continuation unsupported")
	errConfigIncludeOperations  = errors.New("configuration include operation cap exceeded")
	errConfigDirectiveWork      = errors.New("configuration directive work cap exceeded")
	errConfigLineWork           = errors.New("configuration line work cap exceeded")
	errConfigIncludeSyntax      = errors.New("configuration include syntax unresolved")
	errApacheServerRootOrdering = errors.New("Apache ServerRoot ordering unsupported")
	errUnsupportedGlobSyntax    = errors.New("unsupported configuration glob syntax")
	errIncludeGlobDirectory     = errors.New("configuration include glob matched directory")
	errConfigGlobWork           = errors.New("configuration glob work cap exceeded")
	errConfigGlobBudget         = errors.New("configuration glob work budget exceeded")
	errConfigGlobOutsideRoots   = errors.New("configuration glob path outside approved roots")
	errConfigIncludeMissing     = errors.New("configuration include missing")
	errConfigFileWork           = errors.New("configuration file work cap exceeded")
	errConfigIncludeCycle       = errors.New("configuration include cycle detected")
	errConfigByteWork           = errors.New("configuration byte work cap exceeded")
	errConfigIncludeUnavailable = errors.New("configuration include unavailable")
	errConfigRelativeAfterCD    = errors.New("relative include after working directory change")
	errPostfixMasterUnavailable = errors.New("Postfix master.cf unavailable")
	errPostfixEntryUnsupported  = errors.New("Postfix audit requires main.cf")
)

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
				parse = func(data []byte, activeDefault, section string) (tlsconf.Observation, []tlsconf.Include, error) {
					return tlsconf.ParseConfigWithState(data, software, activeDefault, section)
				}
			}
			return runTLSConf(ctx, opt, tool, software, parse)
		})
	}
}

type configBudget struct {
	bytes, files, directives, lines   int
	handoffReferences, directoryWalks int
	includeWork                       int
	workingDirectoryChanged           bool
	globDirectories, globEntries      int
	apacheServerRoots                 int
	apacheIncludeSeen                 bool
	seen                              map[string]bool
	rawFiles                          map[string][]byte
	statements                        map[string][]string
	plainStatements                   map[string][]bool
	handoffSeen                       map[string]bool
	entry, base                       string
}

func (budget *configBudget) ReserveGlobDirectory() bool {
	if budget.globDirectories+budget.globEntries >= 10000 {
		return false
	}
	budget.globDirectories++
	return true
}

func (budget *configBudget) RemainingGlobEntries() int {
	remaining := 10000 - budget.globDirectories - budget.globEntries
	if remaining < 0 {
		return 0
	}
	return remaining
}

func (budget *configBudget) ReserveGlobEntries(count int) bool {
	if count < 0 || count > budget.RemainingGlobEntries() {
		return false
	}
	budget.globEntries += count
	return true
}

func runTLSConf(_ context.Context, opt Options, tool catalog.ToolID, software tlsconf.Software, parse configParser) Result {
	return runTLSConfWithSetup(opt, tool, software, parse, nil)
}

func runTLSConfWithSetup(opt Options, tool catalog.ToolID, software tlsconf.Software, parse configParser, setup configParserSetup) Result {
	a := newAuditor(opt, tool)
	entry := a.opt.Path
	raw, ok := a.read(entry, a.opt.Source == report.TargetSourceArgument)
	if !ok {
		return a.entryFailed(entry)
	}
	base := path.Dir(entry)
	if software == tlsconf.SoftwareApache {
		base = ""
	}
	budget := configBudget{bytes: len(raw), files: 1, seen: map[string]bool{entry: true}, rawFiles: map[string][]byte{entry: raw}, statements: map[string][]string{}, plainStatements: map[string][]bool{}, handoffSeen: map[string]bool{}, entry: entry, base: base}
	if software == tlsconf.SoftwareOpenVPN {
		// Inline blocks hold key material: clear every buffer read for this
		// run once grading is done (memory hygiene, not a guarantee).
		defer func() {
			for _, data := range budget.rawFiles {
				wipe(data)
			}
		}()
	}
	inheritedSystemDefault := ""
	if software == tlsconf.SoftwareOpenSSL && entry == catalog.ConfigRootOpenSSLBackend() {
		inheritedSystemDefault = tlsconf.OpenSSLStandaloneSystemDefault
	}
	var setupErr error
	if setup != nil {
		parse, setupErr = setup(a, entry, raw, &budget, parse)
	}
	var expanded []byte
	var err error
	if setupErr != nil {
		expanded = raw
		err = setupErr
	} else {
		expanded, err = expandTLSConfig(a, entry, raw, software, &budget, 0, inheritedSystemDefault, "", map[string]bool{entry: true}, parse)
	}
	obs, _, parseErr := parse(expanded, inheritedSystemDefault, "")
	if err == nil {
		err = parseErr
	}
	if err != nil {
		obs.Complete = false
		if isConfigIncludeError(err) {
			obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveInclude)
		}
		a.fail(codes.CodeParseError, "%s: %s; grades withheld", entry, configParseErrorDetail(err))
		a.ungraded = true
	}
	resolveTLSConfigPaths(&obs, budget.base, software)
	for i := range obs.Contexts {
		resolveTLSConfigPaths(&obs.Contexts[i], budget.base, software)
	}
	if !obs.Complete {
		a.ungraded = true
	}
	obs.Profile = opt.Profile
	for i := range obs.Contexts {
		obs.Contexts[i].Profile = opt.Profile
	}
	if software == tlsconf.SoftwareOpenSSL && obs.OpenSSLSystemDefaultRef != "" && !obs.OpenSSLSystemDefaultSeen {
		obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveOpenSSLConf)
		obs.GroupsSource = tlsconf.ValueExplicit
		obs.VersionSrc = tlsconf.ValueExplicit
	}
	if software == tlsconf.SoftwareHAProxy {
		certificateReferences := append([]string(nil), obs.CertPaths...)
		for _, certPath := range certificateReferences {
			certPath = path.Clean(certPath)
			if budget.handoffSeen[certPath] {
				continue
			}
			if budget.handoffReferences >= 64 {
				a.skip("HAProxy certificate directory", report.UncheckedTruncated, "certificate handoff reference cap reached")
				break
			}
			budget.handoffSeen[certPath] = true
			budget.handoffReferences++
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
	if len(certificatePaths) > 64 {
		certificatePaths = certificatePaths[:64]
		a.skip("certificate references", report.UncheckedTruncated, "certificate handoff reference cap reached")
	}
	obs.CertificatesOutsideRoots = outsideCertificatePaths
	for i := range obs.Contexts {
		_, outside := referencedCertificatePaths(obs.Contexts[i].CertPaths, x509Roots)
		obs.Contexts[i].CertificatesOutsideRoots = outside
	}
	dhBitsByPath := map[string]int{}
	for _, parameterFile := range obs.DHParamPaths {
		if budget.seen[parameterFile] {
			continue
		}
		if budget.files >= 128 {
			obs.Complete = false
			obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveDHParameters)
			propagateConfigIssue(&obs, parameterFile, tlsconf.DirectiveDHParameters, false)
			a.ungraded = true
			a.fail(codes.CodeParseError, "configuration file cap exceeded; grades withheld")
			continue
		}
		budget.seen[parameterFile] = true
		budget.files++
		data, ok, reason := a.readConfigInclude(parameterFile, int64((1<<20)-budget.bytes))
		if !ok {
			obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveDHParameters)
			propagateConfigIssue(&obs, parameterFile, tlsconf.DirectiveDHParameters, false)
			a.ungraded = true
			if reason == discover.ReasonTruncated {
				a.fail(codes.CodeParseError, "DH parameter byte cap exceeded; grades withheld")
			} else {
				a.fail(codes.CodeParseError, "DH parameter file unavailable; grades withheld")
			}
			continue
		}
		budget.bytes += len(data)
		budget.rawFiles[parameterFile] = data
		if budget.bytes > 1<<20 {
			obs.Complete = false
			obs.Unresolved = appendDirective(obs.Unresolved, tlsconf.DirectiveDHParameters)
			propagateConfigIssue(&obs, parameterFile, tlsconf.DirectiveDHParameters, false)
			a.ungraded = true
			a.fail(codes.CodeParseError, "configuration byte cap exceeded; grades withheld")
			continue
		}
		bits, parseErr := dhParameterBits(data)
		if parseErr != nil {
			obs.Unparsed = appendUniqueDirectives(obs.Unparsed, tlsconf.DirectiveDHParameters)
			propagateConfigIssue(&obs, parameterFile, tlsconf.DirectiveDHParameters, true)
			for i := range obs.Contexts {
				if hasPath(obs.Contexts[i].DHParamPaths, parameterFile) {
					obs.Contexts[i].Unparsed = appendUniqueDirectives(obs.Contexts[i].Unparsed, tlsconf.DirectiveDHParameters)
				}
			}
			a.ungraded = true
			a.fail(codes.CodeParseError, "DH parameter file malformed; grades withheld")
			continue
		}
		dhBitsByPath[parameterFile] = bits
		if obs.DHParamBits == 0 || bits < obs.DHParamBits {
			obs.DHParamBits = bits
		}
	}
	for i := range obs.Contexts {
		for _, parameterFile := range obs.Contexts[i].DHParamPaths {
			bits := dhBitsByPath[parameterFile]
			if bits > 0 && (obs.Contexts[i].DHParamBits == 0 || bits < obs.Contexts[i].DHParamBits) {
				obs.Contexts[i].DHParamBits = bits
			}
		}
	}
	applyTLSDefaults(&obs, software)
	for i := range obs.Contexts {
		applyTLSDefaults(&obs.Contexts[i], software)
		obs.Contexts[i].Profile = opt.Profile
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
	case tlsconf.SoftwarePostfix:
		obs.DefaultBasis = tlsconf.DefaultPostfix3xTLS10
	case tlsconf.SoftwareOpenVPN:
		obs.DefaultBasis = tlsconf.DefaultOpenVPN26TLS12
	}
	for i := range obs.Contexts {
		obs.Contexts[i].DefaultBasis = obs.DefaultBasis
	}
	for _, serving := range obs.Contexts {
		if tlsconf.IsServingContext(serving) && serving.TLSContext && (serving.TLSStatusUnresolved || len(serving.Unresolved) > 0 || len(serving.Unparsed) > 0) {
			a.ungraded = true
			detail := "TLS serving context has unresolved grade-relevant configuration; verdict withheld"
			if len(serving.HybridBasis) > 0 {
				basis := make([]string, len(serving.HybridBasis))
				for i, reason := range serving.HybridBasis {
					basis[i] = string(reason)
				}
				detail += " (hybrid groups need evidence: " + strings.Join(basis, ", ") + ")"
			}
			a.fail(codes.CodeParseError, "%s", detail)
			break
		}
	}
	if software == tlsconf.SoftwareOpenSSL && (len(obs.Unresolved) > 0 || len(obs.Unparsed) > 0) {
		a.ungraded = true
		a.fail(codes.CodeParseError, "OpenSSL TLS configuration has unresolved grade-relevant values; verdict withheld")
	}
	if obs.Complete && (software == tlsconf.SoftwareNginx || software == tlsconf.SoftwareApache || software == tlsconf.SoftwareHAProxy || software == tlsconf.SoftwarePostfix || software == tlsconf.SoftwareOpenVPN || software == tlsconf.SoftwareDovecot) {
		if len(obs.Contexts) == 0 && obs.ServerContexts == 0 {
			obs.NoTLSContexts = true
			a.skip(entry, report.UncheckedPlaintextOrUnknown, "no TLS serving context")
		}
	}
	if len(obs.Contexts) > 0 {
		servingContexts, tlsContexts, skippedContexts := 0, 0, 0
		for _, context := range obs.Contexts {
			if !tlsconf.IsServingContext(context) {
				continue
			}
			servingContexts++
			if context.TLSContext {
				tlsContexts++
			} else {
				skippedContexts++
			}
		}
		obs.ContextsSkippedNonTLS = skippedContexts
		if (servingContexts == 0 || tlsContexts == 0) && obs.Complete {
			obs.NoTLSContexts = true
			a.skip(entry, report.UncheckedPlaintextOrUnknown, "no TLS serving context")
		}
	}
	findings := catalog.RunChecks(tool, catalog.Observations{catalog.ObservationLocal: obs})
	result := a.finish(a.newTarget(entry), findings)
	result.CertificatePaths = certificatePaths
	result.CertificatesOutside = outsideCertificatePaths
	return result
}

func isConfigIncludeError(err error) bool {
	for _, sentinel := range []error{
		errConfigIncludeDepth,
		errConfigIncludeOperations,
		errConfigIncludeSyntax,
		errConfigDirectiveWork,
		errConfigLineWork,
		errConfigIncludeMissing,
		errConfigFileWork,
		errConfigIncludeCycle,
		errConfigByteWork,
		errConfigIncludeUnavailable,
		errConfigRelativeAfterCD,
		errConfigGlobWork,
		errConfigGlobOutsideRoots,
		errUnsupportedGlobSyntax,
		errIncludeGlobDirectory,
	} {
		if errors.Is(err, sentinel) {
			return true
		}
	}
	return false
}

func propagateConfigIssue(observation *tlsconf.Observation, file string, directive tlsconf.Directive, unparsed bool) {
	for i := range observation.Contexts {
		if !hasPath(observation.Contexts[i].DHParamPaths, file) {
			continue
		}
		if unparsed {
			observation.Contexts[i].Unparsed = appendUniqueDirectives(observation.Contexts[i].Unparsed, directive)
		} else {
			observation.Contexts[i].Unresolved = appendDirective(observation.Contexts[i].Unresolved, directive)
		}
	}
}

func applyTLSDefaults(obs *tlsconf.Observation, software tlsconf.Software) {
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
	if budget.directoryWalks >= 64 {
		a.skip("HAProxy certificate directory", report.UncheckedTruncated, "certificate directory walk cap reached")
		return nil, false
	}
	budget.directoryWalks++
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
	if len(entries) > 32 {
		a.skip("HAProxy certificate directory", report.UncheckedTruncated, "certificate handoff capped; TLS grades retained")
		return nil, true
	}
	paths := make([]string, 0, len(entries))
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		ext := strings.ToLower(path.Ext(entry.Name()))
		if ext == catalog.CertificateExtCRT() || ext == catalog.CertificateExtPEM() || ext == catalog.CertificateExtCER() || ext == catalog.CertificateExtDER() {
			paths = append(paths, path.Join(p, entry.Name()))
		}
	}
	return paths, true
}

func expandTLSConfig(a *auditor, current string, raw []byte, software tlsconf.Software, budget *configBudget, depth int, inheritedSystemDefault, initialSection string, active map[string]bool, parse configParser) ([]byte, error) {
	if depth > 4 {
		return nil, errConfigIncludeDepth
	}
	if software == tlsconf.SoftwareNginx && nginxContinuationAffectsTLS(raw) {
		return nil, errConfigLineContinuation
	}
	statements, tokenized := budget.statements[current]
	plain := budget.plainStatements[current]
	if !tokenized {
		newStatements, tokenErr := tlsconf.SourceStatements(raw, software)
		if tokenErr != nil {
			return nil, tokenErr
		}
		statements = newStatements
		budget.statements[current] = statements
		plain = make([]bool, len(statements))
		for i, statement := range statements {
			plain[i] = tlsconf.PlainStatement(statement, software)
		}
		budget.plainStatements[current] = plain
	}
	for _, statement := range statements {
		if !isConfigIncludeStatement(statement, software) {
			continue
		}
		budget.includeWork++
		if budget.includeWork > 4096 {
			return nil, errConfigIncludeOperations
		}
	}
	var obs tlsconf.Observation
	var includes []tlsconf.Include
	var err error
	switch software {
	case tlsconf.SoftwarePostfix, tlsconf.SoftwareDovecot, tlsconf.SoftwareOpenVPN, tlsconf.SoftwareSSHClient:
		obs, includes, err = parse(raw, inheritedSystemDefault, initialSection)
	default:
		obs, includes, err = tlsconf.ParseConfigStatementsForSplicing(raw, software, inheritedSystemDefault, initialSection, statements)
	}
	if err != nil {
		return nil, err
	}
	budget.directives += obs.DirectiveCount
	budget.lines += obs.LineCount
	if budget.directives > 10000 {
		return nil, errConfigDirectiveWork
	}
	if budget.lines > 10000 {
		return nil, errConfigLineWork
	}
	base := budget.base
	if software == tlsconf.SoftwareApache {
		if obs.ServerRoot != "" {
			root := obs.ServerRoot
			if !strings.HasPrefix(root, "/") {
				root = path.Join(apacheDefaultRoot(budget.entry), base, root)
			}
			base = path.Clean(root)
		} else if base == "" {
			base = apacheDefaultRoot(budget.entry)
		}
	}
	if depth == 0 {
		budget.base = base
	}
	used := make([]bool, len(includes))
	var expanded strings.Builder
	for statementIndex, statement := range statements {
		plainTokenStatement := plain[statementIndex]
		if software == tlsconf.SoftwareOpenVPN && tlsconf.OpenVPNChangesDirectory(statement) {
			// Statements are visited in textual order, an include at its
			// position, so only what follows a cd sees the changed directory.
			budget.workingDirectoryChanged = true
		}
		if isConfigIncludeStatement(statement, software) && !plainTokenStatement {
			return nil, errConfigIncludeSyntax
		}
		includePath, isInclude := sourceIncludePath(statement, software, plainTokenStatement)
		if isConfigIncludeStatement(statement, software) {
			if software == tlsconf.SoftwareApache {
				budget.apacheIncludeSeen = true
			}
		}
		if software == tlsconf.SoftwareApache {
			fields := strings.Fields(strings.TrimSpace(statement))
			if len(fields) > 0 {
				keyword, _ := tlsconf.ParseApacheDirective(tlsconf.CanonicalKeyword(fields[0], software))
				if keyword == tlsconf.ApacheServerRoot {
					budget.apacheServerRoots++
					if budget.apacheServerRoots > 1 || budget.apacheIncludeSeen {
						return nil, errApacheServerRootOrdering
					}
				}
			}
		}
		if !isInclude {
			expanded.WriteString(rewriteRelativeTLSPaths(statement, current, base, software, plainTokenStatement))
			expanded.WriteByte('\n')
			continue
		}
		includeIndex := findInclude(includes, used, includePath)
		if includeIndex < 0 {
			expanded.WriteString(statement)
			expanded.WriteByte('\n')
			continue
		}
		used[includeIndex] = true
		include := includes[includeIndex]
		pattern := strings.Trim(include.Path, "\"'")
		if !strings.HasPrefix(pattern, "/") {
			if software == tlsconf.SoftwareOpenVPN && budget.workingDirectoryChanged {
				// cd moves the directory relative files load from; cwd is not tracked.
				return nil, errConfigRelativeAfterCD
			}
			pattern = path.Join(relativeIncludeBase(current, budget.entry, software, base), pattern)
		}
		if strings.ContainsAny(pattern, "[]{}!") {
			return nil, errUnsupportedGlobSyntax
		}
		patternHasMeta := strings.ContainsAny(pattern, "*?")
		var paths []string
		if patternHasMeta {
			budget.includeWork++
			if budget.includeWork > 4096 {
				return nil, errConfigIncludeOperations
			}
			result := a.globWithConfigBudget(pattern, budget)
			if (software == tlsconf.SoftwareApache || software == tlsconf.SoftwareDovecot) && len(result.DirectoryMatches) > 0 {
				return nil, errIncludeGlobDirectory
			}
			if result.Err != nil && result.Reason == discover.ReasonPathOutsideRoots {
				return nil, errConfigGlobOutsideRoots
			}
			paths = append(paths, result.Matches...)
			sort.Strings(paths)
			complete := (result.Err == nil || result.Reason == discover.ReasonNotFound) && !result.Truncated
			if software == tlsconf.SoftwareNginx && result.Err == nil && !result.Truncated {
				complete = true
			}
			if !complete {
				if result.Truncated {
					a.skip("included configuration", report.UncheckedTruncated, "include expansion truncated")
				}
				return nil, errConfigGlobWork
			}
		} else {
			paths = []string{pattern}
		}
		if len(paths) == 0 {
			if include.Optional || patternHasMeta && (software == tlsconf.SoftwareNginx || software == tlsconf.SoftwareDovecot) {
				continue
			}
			return nil, errConfigIncludeMissing
		}
		for _, file := range paths {
			if budget.files >= 128 {
				return nil, errConfigFileWork
			}
			file = path.Clean(file)
			if active[file] {
				return nil, errConfigIncludeCycle
			}
			child, cached := budget.rawFiles[file]
			if !cached {
				remaining := int64((1 << 20) - budget.bytes)
				if remaining <= 0 {
					return nil, errConfigByteWork
				}
				var reason discover.Reason
				child, cached, reason = a.readConfigInclude(file, remaining)
				if !cached {
					if include.Optional && reason == discover.ReasonNotFound {
						continue
					}
					return nil, errConfigIncludeUnavailable
				}
				budget.rawFiles[file] = child
				budget.seen[file] = true
			}
			budget.files++
			budget.bytes += len(child)
			if budget.bytes > 1<<20 {
				return nil, errConfigByteWork
			}
			childSystemDefault := obs.OpenSSLSystemDefaultRef
			if childSystemDefault == "" {
				childSystemDefault = inheritedSystemDefault
			}
			active[file] = true
			childText, childErr := expandTLSConfig(a, file, child, software, budget, depth+1, childSystemDefault, include.Section, active, parse)
			delete(active, file)
			if childErr != nil {
				return nil, childErr
			}
			expanded.Write(childText)
		}
	}
	return []byte(expanded.String()), nil
}

func isConfigIncludeStatement(statement string, software tlsconf.Software) bool {
	if software == tlsconf.SoftwareOpenVPN {
		return openVPNIncludeStatement(statement)
	}
	fields := strings.Fields(strings.TrimSpace(statement))
	if len(fields) == 0 {
		return false
	}
	first := fields[0]
	if software == tlsconf.SoftwareOpenSSL {
		if equal := strings.IndexByte(first, '='); equal >= 0 {
			first = first[:equal]
		}
	}
	keyword := tlsconf.CanonicalKeyword(first, software)
	switch software {
	case tlsconf.SoftwareNginx:
		return strings.EqualFold(keyword, string(tlsconf.DirectiveInclude))
	case tlsconf.SoftwareApache:
		directive, _ := tlsconf.ParseApacheDirective(keyword)
		return directive == tlsconf.ApacheInclude || directive == tlsconf.ApacheIncludeOptional
	case tlsconf.SoftwareOpenSSL:
		return strings.EqualFold(keyword, string(tlsconf.OpenSSLInclude))
	case tlsconf.SoftwareDovecot:
		directive, _ := tlsconf.ParseDovecotDirective(keyword)
		return directive == tlsconf.DovecotInclude || directive == tlsconf.DovecotIncludeTry
	default:
		return false
	}
}

func openVPNIncludeStatement(statement string) bool {
	_, ok := tlsconf.OpenVPNIncludeStatement(statement)
	return ok
}

func sourceIncludePath(statement string, software tlsconf.Software, plain bool) (string, bool) {
	if !plain {
		return "", false
	}
	if software == tlsconf.SoftwareOpenVPN {
		return tlsconf.OpenVPNIncludeStatement(statement)
	}
	line := strings.TrimSpace(statement)
	if software == tlsconf.SoftwareNginx {
		line = strings.TrimSpace(strings.TrimSuffix(line, ";"))
		fields := strings.Fields(line)
		if len(fields) > 1 && strings.EqualFold(tlsconf.CanonicalKeyword(fields[0], software), string(tlsconf.DirectiveInclude)) {
			return strings.Trim(fields[1], "\"'"), true
		}
	}
	if software == tlsconf.SoftwareOpenSSL {
		fields := strings.Fields(line)
		if len(fields) > 0 {
			first := fields[0]
			if equal := strings.IndexByte(first, '='); equal >= 0 && strings.EqualFold(tlsconf.CanonicalKeyword(first[:equal], software), string(tlsconf.OpenSSLInclude)) {
				if value := first[equal+1:]; value != "" {
					return strings.Trim(value, "\"'"), true
				}
				if len(fields) > 1 {
					return strings.TrimPrefix(strings.Trim(fields[1], "\"'"), "="), true
				}
			}
		}
		if len(fields) > 1 && strings.EqualFold(tlsconf.CanonicalKeyword(fields[0], software), string(tlsconf.OpenSSLInclude)) {
			if fields[1] == "=" && len(fields) > 2 {
				return strings.Trim(fields[2], "\"'"), true
			}
			return strings.Trim(fields[1], "\"'"), true
		}
	}
	if software == tlsconf.SoftwareApache {
		fields := strings.Fields(line)
		if len(fields) > 1 {
			keyword, _ := tlsconf.ParseApacheDirective(tlsconf.CanonicalKeyword(fields[0], software))
			if keyword == tlsconf.ApacheInclude || keyword == tlsconf.ApacheIncludeOptional {
				return strings.Trim(fields[1], "\"'"), true
			}
		}
	}
	if software == tlsconf.SoftwareDovecot {
		fields := strings.Fields(line)
		if len(fields) == 2 {
			directive, _ := tlsconf.ParseDovecotDirective(tlsconf.CanonicalKeyword(fields[0], software))
			if directive == tlsconf.DovecotInclude || directive == tlsconf.DovecotIncludeTry {
				return strings.Trim(fields[1], "\"'"), true
			}
		}
	}
	return "", false
}

func findInclude(includes []tlsconf.Include, used []bool, includePath string) int {
	for i, include := range includes {
		if !used[i] && path.Clean(strings.Trim(include.Path, "\"'")) == path.Clean(includePath) {
			return i
		}
	}
	return -1
}

func rewriteRelativeTLSPaths(statement, current, apacheBase string, software tlsconf.Software, plain bool) string {
	if !plain || software == tlsconf.SoftwareOpenVPN {
		return statement
	}
	if software == tlsconf.SoftwareDovecot {
		return rewriteDovecotPath(statement, current)
	}
	fields := strings.Fields(statement)
	if len(fields) < 2 {
		return statement
	}
	suffix := ""
	if software == tlsconf.SoftwareNginx && strings.HasSuffix(statement, ";") {
		suffix = ";"
	}
	base := path.Dir(current)
	if software == tlsconf.SoftwareApache && apacheBase != "" {
		base = apacheBase
	}
	resolve := func(index int) {
		if index >= len(fields) || strings.Contains(fields[index], "$") {
			return
		}
		value := strings.Trim(fields[index], "\"';")
		if value == "" {
			return
		}
		if !strings.HasPrefix(value, "/") {
			value = path.Join(base, value)
		}
		fields[index] = value
	}
	switch software {
	case tlsconf.SoftwareNginx:
		keyword, _ := tlsconf.ParseNginxDirective(tlsconf.CanonicalKeyword(fields[0], software))
		if keyword == tlsconf.NginxSSLDHParam || keyword == tlsconf.NginxSSLCertificate {
			resolve(1)
		}
	case tlsconf.SoftwareApache:
		keyword, _ := tlsconf.ParseApacheDirective(tlsconf.CanonicalKeyword(fields[0], software))
		if keyword == tlsconf.ApacheSSLCertificateFile {
			resolve(1)
		} else if keyword == tlsconf.ApacheSSLOpenSSLConfCmd && len(fields) > 2 && strings.EqualFold(fields[1], string(tlsconf.DirectiveDHParameters)) {
			resolve(2)
		}
	case tlsconf.SoftwareOpenSSL:
		pair := strings.SplitN(statement, "=", 2)
		if len(pair) == 2 && strings.EqualFold(strings.TrimSpace(pair[0]), string(tlsconf.DirectiveDHParameters)) {
			value := strings.Trim(strings.TrimSpace(pair[1]), "\"'")
			if !strings.HasPrefix(value, "/") && !strings.Contains(value, "$") {
				return pair[0] + " = " + path.Join(base, value)
			}
		}
	}
	return strings.Join(fields, " ") + suffix
}

// rewriteDovecotPath makes a relative certificate or DH path absolute from the
// directory of the file that holds it, as Dovecot's fix_relative_path does.
func rewriteDovecotPath(statement, current string) string {
	key, value, found := strings.Cut(statement, "=")
	if !found {
		return statement
	}
	directive, err := tlsconf.ParseDovecotDirective(tlsconf.CanonicalKeyword(strings.TrimSpace(key), tlsconf.SoftwareDovecot))
	if err != nil {
		return statement
	}
	marker := ""
	switch directive {
	case tlsconf.DovecotSSLCert, tlsconf.DovecotSSLDH:
		marker = "<"
	case tlsconf.DovecotSSLServerCertFile, tlsconf.DovecotSSLServerDHFile:
	default:
		return statement
	}
	target := strings.TrimSpace(value)
	if marker != "" {
		target = strings.TrimSpace(strings.TrimPrefix(target, marker))
	}
	unquoted := strings.Trim(target, "\"")
	if unquoted == "" || strings.HasPrefix(unquoted, "/") {
		return statement
	}
	return strings.TrimSpace(key) + " = " + marker + path.Join(path.Dir(current), unquoted)
}

func configParseErrorDetail(err error) string {
	switch {
	case errors.Is(err, tlsconf.ErrConfigInput):
		return "invalid or oversized configuration input"
	case errors.Is(err, tlsconf.ErrConfigLineLimit):
		return "configuration line cap exceeded"
	case errors.Is(err, tlsconf.ErrDirectiveLimit), errors.Is(err, errConfigDirectiveWork):
		return "configuration directive cap exceeded"
	case errors.Is(err, errConfigLineWork):
		return "configuration line work cap exceeded"
	case errors.Is(err, tlsconf.ErrConfigStatementLimit):
		return "configuration statement cap exceeded"
	case errors.Is(err, tlsconf.ErrConfigBlockDepth):
		return "configuration block depth cap exceeded"
	case errors.Is(err, errConfigIncludeDepth):
		return "configuration include depth cap exceeded"
	case errors.Is(err, errConfigFileWork):
		return "configuration file cap exceeded"
	case errors.Is(err, errConfigIncludeOperations):
		return "configuration include operation cap exceeded"
	case errors.Is(err, errConfigLineContinuation):
		return "configuration line continuation unsupported"
	case errors.Is(err, tlsconf.ErrRepeatedOpenSSLStructure):
		return "repeated OpenSSL configuration structure"
	case errors.Is(err, errUnsupportedGlobSyntax):
		return "unsupported configuration glob syntax"
	case errors.Is(err, errIncludeGlobDirectory):
		return "configuration include glob matched directory"
	case errors.Is(err, errConfigGlobOutsideRoots):
		return "configuration glob path outside approved roots"
	case errors.Is(err, errConfigByteWork):
		return "configuration byte cap exceeded"
	case errors.Is(err, errConfigGlobWork):
		return "configuration glob cap exceeded"
	case errors.Is(err, errConfigGlobBudget):
		return "configuration glob work cap exceeded"
	case errors.Is(err, errApacheServerRootOrdering):
		return "Apache ServerRoot ordering unsupported"
	case errors.Is(err, tlsconf.ErrPostfixServiceLimit):
		return "Postfix service cap exceeded"
	case errors.Is(err, errPostfixMasterUnavailable):
		return "Postfix master.cf unavailable"
	case errors.Is(err, errPostfixEntryUnsupported):
		return "Postfix audit requires main.cf"
	case errors.Is(err, errConfigRelativeAfterCD):
		return "relative include after a working directory change"
	case errors.Is(err, tlsconf.ErrConfigInlineBlock):
		return "unterminated inline configuration block"
	default:
		return "configuration parse incomplete"
	}
}

func nginxContinuationAffectsTLS(data []byte) bool {
	lines := strings.Split(string(data), "\n")
	for index, raw := range lines {
		line := strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimRight(line, " \t")
		if !strings.HasSuffix(trimmed, "\\") {
			continue
		}
		prefix := strings.TrimSuffix(trimmed, "\\")
		segmentStart := strings.LastIndexAny(prefix, ";{}") + 1
		joined := prefix[segmentStart:]
		for next := index + 1; next < len(lines); next++ {
			part := strings.TrimSuffix(lines[next], "\r")
			part = strings.TrimRight(part, " \t")
			continues := strings.HasSuffix(part, "\\")
			if continues {
				part = strings.TrimSuffix(part, "\\")
			}
			joined += strings.TrimLeft(part, " \t")
			if !continues {
				break
			}
		}
		if nginxJoinedStatementCouldAffectTLS(joined) {
			return true
		}
	}
	return false
}

func nginxJoinedStatementCouldAffectTLS(statement string) bool {
	line := strings.TrimSpace(statement)
	if line == "" || strings.HasPrefix(line, "#") {
		return false
	}
	if strings.HasSuffix(line, "{") {
		header := strings.TrimSpace(strings.TrimSuffix(line, "{"))
		fields := strings.Fields(header)
		if len(fields) == 0 {
			return false
		}
		keyword, _ := tlsconf.ParseNginxKeyword(tlsconf.CanonicalKeyword(fields[0], tlsconf.SoftwareNginx))
		return keyword == tlsconf.NginxBlockHTTP || keyword == tlsconf.NginxBlockStream || keyword == tlsconf.NginxBlockMail || keyword == tlsconf.NginxBlockServer
	}
	line = strings.TrimSpace(strings.TrimSuffix(line, ";"))
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return false
	}
	keyword := tlsconf.CanonicalKeyword(fields[0], tlsconf.SoftwareNginx)
	directive, err := tlsconf.ParseNginxDirective(keyword)
	if err != nil {
		return strings.HasPrefix(strings.ToLower(keyword), string(tlsconf.NginxSSLDirectivePrefix))
	}
	switch directive {
	case tlsconf.NginxInclude, tlsconf.NginxListen, tlsconf.NginxLegacySSL, tlsconf.NginxSSLProtocols, tlsconf.NginxSSLECDHCurve, tlsconf.NginxSSLConfCommand, tlsconf.NginxSSLCertificate, tlsconf.NginxSSLDHParam:
		return true
	default:
		return false
	}
}

func resolveTLSConfigPaths(obs *tlsconf.Observation, base string, software tlsconf.Software) {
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
}

func relativeIncludeBase(current, entry string, software tlsconf.Software, configured string) string {
	switch software {
	case tlsconf.SoftwareNginx:
		return path.Dir(entry)
	case tlsconf.SoftwareApache:
		if configured != "" {
			return configured
		}
		return apacheDefaultRoot(entry)
	case tlsconf.SoftwareOpenVPN:
		// OpenVPN opens relative files from its working directory, which the
		// systemd units set to the entry's directory.
		return path.Dir(entry)
	}
	return path.Dir(current)
}

func apacheDefaultRoot(entry string) string {
	if strings.HasPrefix(entry, catalog.ConfigRootApacheDebian()+string(os.PathSeparator)) {
		return catalog.ConfigRootApacheDebian()
	}
	if strings.HasPrefix(entry, catalog.ConfigRootApacheRHEL()+string(os.PathSeparator)) {
		return catalog.ConfigRootApacheRHEL()
	}
	return path.Dir(entry)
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
		var tooLarge *discover.ErrTooLarge
		if errors.As(err, &tooLarge) {
			return nil, false, discover.ReasonTruncated
		}
		return nil, false, discover.ReasonNone
	}
	return data, true, discover.ReasonNone
}

func (a *auditor) globWithConfigBudget(pattern string, budget *configBudget) discover.GlobResult {
	if files, ok := a.opt.Files.(discover.BudgetedFileAccess); ok {
		return files.GlobWithBudget(pattern, a.roots, budget)
	}
	result := a.opt.Files.Glob(pattern, a.roots)
	for i := 0; i < result.Directories; i++ {
		if !budget.ReserveGlobDirectory() {
			result.Truncated = true
			result.TruncatedDetail = "aggregate glob directory budget exceeded"
			break
		}
	}
	if !budget.ReserveGlobEntries(result.Entries) {
		result.Truncated = true
		result.TruncatedDetail = "aggregate glob entry budget exceeded"
	}
	return result
}

func appendDirective(values []tlsconf.Directive, value tlsconf.Directive) []tlsconf.Directive {
	for _, old := range values {
		if old == value {
			return values
		}
	}
	return append(values, value)
}

func hasPath(paths []string, target string) bool {
	for _, value := range paths {
		if value == target {
			return true
		}
	}
	return false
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
