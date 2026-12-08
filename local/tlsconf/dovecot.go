// SPDX-License-Identifier: Apache-2.0

package tlsconf

import (
	"path"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

// DovecotVersion is an installed Dovecot release read from the package
// database. The zero value means the release is unknown.
type DovecotVersion struct {
	Major, Minor, Patch int
	Known               bool
}

// ParseDovecotVersion reads the leading numeric components of a package
// version such as "1:2.3.19.1+dfsg1-2.1+deb12u6", "2.4.1-1" or "2.3.21.1-2".
func ParseDovecotVersion(raw string) (DovecotVersion, bool) {
	if epoch, rest, ok := strings.Cut(raw, ":"); ok && epoch != "" && strings.Trim(epoch, "0123456789") == "" {
		raw = rest
	}
	var parts [3]int
	for i := range parts {
		end := 0
		for end < len(raw) && raw[end] >= '0' && raw[end] <= '9' {
			end++
		}
		if end == 0 || end > 6 {
			return DovecotVersion{}, false
		}
		parts[i], _ = strconv.Atoi(raw[:end])
		raw = raw[end:]
		if i < 2 {
			if !strings.HasPrefix(raw, ".") {
				return DovecotVersion{}, false
			}
			raw = raw[1:]
		}
	}
	return DovecotVersion{Major: parts[0], Minor: parts[1], Patch: parts[2], Known: true}, true
}

// atLeast reports whether the release is major.minor.patch or later.
func (v DovecotVersion) atLeast(major, minor, patch int) bool {
	if v.Major != major {
		return v.Major > major
	}
	if v.Minor != minor {
		return v.Minor > minor
	}
	return v.Patch >= patch
}

// dovecotBasisFor names the generation the protocol default is assumed from.
// ssl_min_protocol defaults to TLSv1.2 from 2.3.15 and in 2.4 and allowed
// TLSv1 before; an unknown release takes the weaker assumption.
func dovecotBasisFor(version DovecotVersion) DefaultBasis {
	switch {
	case !version.Known:
		return DefaultDovecotUnknownTLS1
	case version.atLeast(2, 3, 15):
		return DefaultDovecot23TLS12
	default:
		return DefaultDovecotPre2315TLS1
	}
}

// ParseDovecotConfigWithVersion parses one configuration and records the
// default basis of the installed release.
func ParseDovecotConfigWithVersion(data []byte, version DovecotVersion) (Observation, []Include, error) {
	statements, err := SourceStatements(data, SoftwareDovecot)
	if err != nil {
		return Observation{Software: SoftwareDovecot, Complete: false}, nil, err
	}
	return parseDovecotConfigVersion(data, statements, version)
}

func parseDovecotConfig(data []byte, lines []string) (Observation, []Include, error) {
	return parseDovecotConfigVersion(data, lines, DovecotVersion{})
}

func parseDovecotConfigVersion(data []byte, lines []string, version DovecotVersion) (Observation, []Include, error) {
	obs := Observation{
		Software:       SoftwareDovecot,
		Scope:          ScopeServer,
		TLSContext:     true,
		Complete:       true,
		GroupsSource:   ValueDefault,
		GroupsScope:    ScopeServer,
		VersionSrc:     ValueDefault,
		VersionScope:   ScopeServer,
		DefaultBasis:   dovecotBasisFor(version),
		LineCount:      strings.Count(string(data), "\n") + 1,
		ServerContexts: 1,
	}
	if len(data) > 1<<20 || !utf8.Valid(data) || strings.IndexByte(string(data), 0) >= 0 {
		obs.Complete = false
		return dovecotWithContext(obs), nil, ErrConfigInput
	}
	if len(lines) > 10000 {
		obs.Complete = false
		return dovecotWithContext(obs), nil, ErrConfigLineLimit
	}
	var includes []Include
	var blocks []DovecotBlock
	for _, raw := range lines {
		if len(raw) > 64<<10 {
			obs.Complete = false
			return dovecotWithContext(obs), includes, ErrConfigLineLimit
		}
		line := strings.TrimSpace(dovecotComment(raw))
		if line == "" {
			continue
		}
		if line == "}" {
			if len(blocks) == 0 {
				obs.Complete = false
				return dovecotWithContext(obs), includes, ErrUnsupportedConfigStructure
			}
			blocks = blocks[:len(blocks)-1]
			continue
		}
		if strings.HasSuffix(line, "{") {
			if len(blocks) >= 64 {
				obs.Complete = false
				return dovecotWithContext(obs), includes, ErrConfigBlockDepth
			}
			// An unrecognised keyword (service, namespace, passdb) is kept as an
			// empty kind: it still withholds TLS keys, like a scoped block.
			kind, _ := ParseDovecotBlock(strings.Fields(line)[0])
			blocks = append(blocks, kind)
			continue
		}
		key, value, hasValue := dovecotAssignment(line)
		if key == "" {
			continue
		}
		obs.DirectiveCount++
		if obs.DirectiveCount > 10000 {
			obs.Complete = false
			return dovecotWithContext(obs), includes, ErrDirectiveLimit
		}
		directive, recognized := parseDovecotDirective(key)
		if !recognized {
			continue
		}
		if len(blocks) > 0 {
			switch directive {
			case DovecotSSL:
				// A listener's own ssl (service imap-login { inet_listener imaps
				// { ssl = yes } }) selects implicit TLS for that port; it does not
				// change the global TLS settings, so it is not graded. Under
				// protocol, local, remote or local_name it may replace them.
				if dovecotListenerOnly(blocks) {
					continue
				}
				withholdAll(&obs, DirectiveDovecotSSL, ScopeServer, true)
			case DovecotSSLMinProtocol:
				withholdDimension(&obs, DirectiveDovecotSSLMinProtocol, ScopeServer, false, true, false)
			case DovecotSSLCurveList:
				withholdDimension(&obs, DirectiveDovecotSSLCurveList, ScopeServer, true, false, false)
			case DovecotSSLCert, DovecotSSLServerCertFile:
				if hasValue && PlainStatement(line, SoftwareDovecot) {
					if certPath, ok := dovecotCertificatePath(directive, value); ok {
						obs.CertPaths = appendDovecotPath(obs.CertPaths, certPath)
					}
				}
			case DovecotSSLDH, DovecotSSLServerDHFile:
				withholdDimension(&obs, Directive(directive), ScopeServer, false, false, true)
			case DovecotInclude, DovecotIncludeTry:
				if !PlainStatement(line, SoftwareDovecot) {
					withholdAll(&obs, Directive(directive), ScopeServer, true)
				} else if includePath, ok := dovecotIncludePath(line); ok {
					includes = append(includes, Include{Path: includePath, Optional: directive == DovecotIncludeTry, Scope: ScopeServer, Context: -1})
				} else {
					withholdAll(&obs, Directive(directive), ScopeServer, true)
				}
			}
			continue
		}
		switch directive {
		case DovecotInclude, DovecotIncludeTry:
			if !PlainStatement(line, SoftwareDovecot) {
				withholdAll(&obs, Directive(directive), ScopeServer, true)
				obs.Complete = false
				return obs, includes, ErrConfigInput
			}
			includePath, ok := dovecotIncludePath(line)
			if !ok {
				withholdAll(&obs, Directive(directive), ScopeServer, true)
				obs.Complete = false
				return obs, includes, ErrConfigInput
			}
			includes = append(includes, Include{Path: includePath, Optional: directive == DovecotIncludeTry, Scope: ScopeServer, Context: -1})
		case DovecotSSL:
			if !hasValue || !PlainStatement(line, SoftwareDovecot) {
				withholdAll(&obs, DirectiveDovecotSSL, ScopeServer, true)
				continue
			}
			state, err := ParseDovecotTLSState(value)
			if err != nil {
				withholdAll(&obs, DirectiveDovecotSSL, ScopeServer, true)
				continue
			}
			// The later assignment wins in both directions.
			obs.TLSContext = state != DovecotTLSDisabled
			obs.NoTLSContexts = state == DovecotTLSDisabled
		case DovecotSSLMinProtocol:
			if !hasValue || !PlainStatement(line, SoftwareDovecot) {
				withholdDimension(&obs, DirectiveDovecotSSLMinProtocol, ScopeServer, false, true, false)
				continue
			}
			version, err := catalog.ParseTLSVersion(value)
			if err != nil {
				if legacy, legacyErr := ParseDovecotProtocol(value); legacyErr == nil && legacy == DovecotProtocolSSLv3 {
					version = catalog.VersionTLS10
				} else {
					withholdDimension(&obs, DirectiveDovecotSSLMinProtocol, ScopeServer, false, true, false)
					continue
				}
			}
			obs.MinVersion = version
			obs.VersionSrc = ValueExplicit
		case DovecotSSLCurveList:
			if !hasValue || !PlainStatement(line, SoftwareDovecot) {
				withholdDimension(&obs, DirectiveDovecotSSLCurveList, ScopeServer, true, false, false)
				continue
			}
			if strings.TrimSpace(value) == "" {
				obs.GroupsSource = ValueDefault
				continue
			}
			groups, valid := dovecotGroups(value)
			if !valid {
				obs.UnknownGroups = true
				obs.GroupsSource = ValueExplicit
				continue
			}
			obs.Groups = groups
			obs.GroupsSource = ValueExplicit
		case DovecotSSLCert, DovecotSSLServerCertFile:
			if !hasValue || !PlainStatement(line, SoftwareDovecot) {
				continue
			}
			certPath, ok := dovecotCertificatePath(directive, value)
			if ok {
				obs.CertPaths = appendDovecotPath(obs.CertPaths, certPath)
			}
		case DovecotSSLDH, DovecotSSLServerDHFile:
			if !hasValue || !PlainStatement(line, SoftwareDovecot) {
				withholdDimension(&obs, Directive(directive), ScopeServer, false, false, true)
				continue
			}
			parameterPath, ok := dovecotCertificatePath(directive, value)
			if ok {
				obs.DHParamPaths = appendDovecotPath(obs.DHParamPaths, parameterPath)
				obs.DHParamScope = ScopeServer
			}
		}
	}
	if len(blocks) != 0 {
		obs.Complete = false
		return dovecotWithContext(obs), includes, ErrUnsupportedConfigStructure
	}
	if obs.TLSStatusUnresolved {
		obs.Groups = nil
		obs.MinVersion = ""
		obs.DHParamBits = 0
		obs.DHParamPaths = nil
	}
	return dovecotWithContext(obs), includes, nil
}

// dovecotListenerOnly reports whether the innermost block is an
// inet_listener with no scoped block around it.
func dovecotListenerOnly(blocks []DovecotBlock) bool {
	for _, block := range blocks {
		switch block {
		case DovecotBlockProtocol, DovecotBlockLocal, DovecotBlockRemote, DovecotBlockLocalName:
			return false
		}
	}
	return blocks[len(blocks)-1] == DovecotBlockInetListener
}

func dovecotWithContext(observation Observation) Observation {
	context := observation
	context.Contexts = nil
	context.ServerContexts = 0
	context.NoTLSContexts = false
	observation.Contexts = []Observation{context}
	observation.ServerContexts = 1
	return observation
}

func dovecotComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' && (i == 0 || line[i-1] == ' ' || line[i-1] == '\t') {
			return line[:i]
		}
	}
	return line
}

func dovecotAssignment(line string) (string, string, bool) {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return "", "", false
	}
	if fields[0] == string(DovecotInclude) || fields[0] == string(DovecotIncludeTry) {
		if len(fields) != 2 {
			return fields[0], "", false
		}
		return fields[0], strings.Trim(fields[1], "\"'"), true
	}
	key, value, found := strings.Cut(line, "=")
	if !found {
		return fields[0], "", false
	}
	return strings.TrimSpace(key), strings.TrimSpace(value), true
}

func parseDovecotDirective(raw string) (DovecotDirective, bool) {
	directive, err := ParseDovecotDirective(CanonicalKeyword(raw, SoftwareDovecot))
	return directive, err == nil
}

func dovecotIncludePath(line string) (string, bool) {
	fields := strings.Fields(line)
	if len(fields) != 2 {
		return "", false
	}
	return strings.Trim(fields[1], "\"'"), true
}

func dovecotCertificatePath(directive DovecotDirective, raw string) (string, bool) {
	value := strings.TrimSpace(raw)
	if directive == DovecotSSLCert || directive == DovecotSSLDH {
		value = strings.TrimPrefix(value, "<")
	}
	value = strings.Trim(value, "\"'")
	if value == "" {
		return "", false
	}
	if !strings.HasPrefix(value, "/") {
		value = path.Join(catalog.ConfigRootDovecot(), value)
	}
	return path.Clean(value), true
}

func dovecotGroups(raw string) ([]catalog.Group, bool) {
	parts := strings.FieldsFunc(raw, func(r rune) bool { return r == ':' || r == ',' || r == ' ' || r == '\t' })
	groups := make([]catalog.Group, 0, len(parts))
	for _, part := range parts {
		group, err := catalog.ParseGroup(part)
		if err != nil {
			return nil, false
		}
		groups = append(groups, group)
	}
	return groups, len(groups) > 0
}

func appendDovecotPath(paths []string, values ...string) []string {
	seen := make(map[string]bool, len(paths))
	for _, value := range paths {
		seen[value] = true
	}
	return appendPostfixPath(paths, seen, values...)
}
