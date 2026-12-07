// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"bufio"
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/discover/names"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type DKIMSelector struct {
	Domain   string
	Selector string
}

type DKIMSelectorIssue struct {
	Subject string
	Reason  report.UncheckedReason
	Detail  string
}

type DKIMSelectorDiscovery struct {
	Selectors []DKIMSelector
	Domains   []string
	Issues    []DKIMSelectorIssue
	Truncated bool
}

const (
	dkimConfigBytes   = 1 << 20
	dkimLineBytes     = 64 << 10
	dkimLineCount     = 10000
	dkimSelectorCap   = 256
	dkimConfigFileCap = 8
)

var ErrDKIMConfigCap = errors.New("DKIM selector configuration cap exceeded")
var ErrDKIMConfigInvalid = errors.New("invalid DKIM selector configuration")

// DiscoverDKIMSelectors reads configuration metadata through FileAccess. It
// never opens private-key paths. A capped or partial source contributes no
// selectors and reports truncated=true.
func DiscoverDKIMSelectors(files FileAccess) ([]DKIMSelector, bool) {
	selectors, _, truncated := DiscoverDKIMSelectorConfig(files)
	return selectors, truncated
}

func DiscoverDKIMSelectorConfig(files FileAccess) ([]DKIMSelector, []DKIMSelectorIssue, bool) {
	discovery := DiscoverDKIMSelectorDetails(files)
	return discovery.Selectors, discovery.Issues, discovery.Truncated
}

func DiscoverDKIMSelectorDetails(files FileAccess) DKIMSelectorDiscovery {
	if files == nil {
		return DKIMSelectorDiscovery{}
	}
	found := map[string]DKIMSelector{}
	domains := map[string]bool{}
	truncated := false
	issues := make([]DKIMSelectorIssue, 0)
	issueSet := map[string]bool{}
	addIssue := func(subject string, reason report.UncheckedReason, detail string) {
		key := subject + "\x00" + string(reason) + "\x00" + detail
		if !issueSet[key] {
			issues = append(issues, DKIMSelectorIssue{Subject: subject, Reason: reason, Detail: detail})
			issueSet[key] = true
		}
	}
	remaining := dkimConfigBytes
	readCount := 0
	read := func(path string, roots []string) []byte {
		readCount++
		if readCount > dkimConfigFileCap || remaining <= 0 {
			truncated = true
			addIssue(path, report.UncheckedTruncated, "DKIM configuration input cap exceeded")
			return nil
		}
		f, _, reason, err := files.Open(path, roots)
		if err != nil || f == nil {
			if reason != ReasonNotFound {
				unchecked := report.UncheckedUnreachable
				if mapped, ok := reason.Unchecked(); ok {
					unchecked = mapped
				}
				detail := "unable to read DKIM configuration input"
				var pathErr *PathError
				if errors.As(err, &pathErr) && pathErr.Detail != "" {
					detail = pathErr.Detail
				} else if err != nil {
					detail = err.Error()
				}
				if unchecked == report.UncheckedTruncated {
					truncated = true
				}
				addIssue(path, unchecked, detail)
			}
			return nil
		}
		defer f.Close()
		b, e := ReadBounded(f, int64(remaining))
		if e != nil {
			var tooLarge *ErrTooLarge
			if errors.As(e, &tooLarge) {
				truncated = true
				remaining = 0
				addIssue(path, report.UncheckedTruncated, tooLarge.Error())
			} else {
				addIssue(path, report.UncheckedUnreachable, e.Error())
			}
			return nil
		}
		remaining -= len(b)
		return b
	}
	conf := read("/etc/opendkim.conf", []string{"/etc/opendkim", "/etc"})
	defaultDomain, defaultSelector, keyTable, err := OpenDKIMConfig(conf)
	if err != nil {
		if errors.Is(err, ErrDKIMConfigCap) {
			truncated = true
			addIssue("/etc/opendkim.conf", report.UncheckedTruncated, err.Error())
		} else {
			addIssue("/etc/opendkim.conf", report.UncheckedValueUnresolved, "OpenDKIM configuration could not be parsed")
		}
	}
	openDKIMDomains, unresolvedDomain := parseOpenDKIMDomains(defaultDomain)
	if unresolvedDomain {
		addIssue("/etc/opendkim.conf", report.UncheckedValueUnresolved, "OpenDKIM Domain contains an indirect or invalid value")
	}
	for _, domain := range openDKIMDomains {
		domains[domain] = true
		if defaultSelector != "" && !hasDynamicValue(defaultSelector) && validSelector(defaultSelector) {
			addSelector(found, domain, defaultSelector)
		}
	}
	if hasDynamicValue(defaultSelector) {
		addIssue("/etc/opendkim.conf", report.UncheckedValueUnresolved, "OpenDKIM Selector uses a dynamic value")
	} else if defaultSelector != "" && !validSelector(defaultSelector) {
		addIssue("/etc/opendkim.conf", report.UncheckedValueUnresolved, "OpenDKIM Selector is invalid")
	}
	if keyTable != "" {
		if strings.HasPrefix(strings.ToLower(keyTable), "dsn:") || strings.HasPrefix(strings.ToLower(keyTable), "ldap:") {
			addIssue("/etc/opendkim.conf", report.UncheckedValueUnresolved, "OpenDKIM KeyTable uses an external lookup")
		} else if tablePath, ok := openDKIMTablePath(keyTable); !ok {
			addIssue("/etc/opendkim.conf", report.UncheckedPathOutsideRoots, "OpenDKIM KeyTable must reside under /etc/opendkim/ or /etc/dkimkeys/")
		} else {
			data := read(tablePath, []string{"/etc/opendkim", "/etc/dkimkeys"})
			selectors, tableDomains, unresolved, e := openDKIMKeyTable(data)
			if e != nil {
				if errors.Is(e, ErrDKIMConfigCap) {
					truncated = true
					addIssue(tablePath, report.UncheckedTruncated, e.Error())
				} else {
					addIssue(tablePath, report.UncheckedValueUnresolved, "OpenDKIM KeyTable could not be parsed")
				}
			} else {
				if unresolved {
					addIssue(tablePath, report.UncheckedValueUnresolved, "OpenDKIM KeyTable uses a dynamic domain or selector")
				}
				for _, s := range selectors {
					addSelector(found, s.Domain, s.Selector)
				}
				for _, domain := range tableDomains {
					domains[domain] = true
				}
			}
		}
	}
	for _, path := range []string{"/etc/rspamd/local.d/dkim_signing.conf", "/etc/rspamd/override.d/dkim_signing.conf"} {
		data := read(path, []string{"/etc/rspamd"})
		selectors, rspamdDomains, unresolved, e := rspamdUCL(data)
		if e != nil {
			if errors.Is(e, ErrDKIMConfigCap) {
				truncated = true
				addIssue(path, report.UncheckedTruncated, e.Error())
			} else {
				addIssue(path, report.UncheckedValueUnresolved, "Rspamd selector configuration could not be parsed")
			}
		} else {
			if unresolved {
				addIssue(path, report.UncheckedValueUnresolved, "Rspamd selector requires a runtime domain or macro")
			}
			for _, s := range selectors {
				addSelector(found, s.Domain, s.Selector)
			}
			for _, domain := range rspamdDomains {
				domains[domain] = true
			}
		}
	}
	for _, path := range []string{"/opt/stalwart/etc/config.toml", "/etc/stalwart/config.toml"} {
		data := read(path, []string{"/opt/stalwart/etc", "/etc/stalwart"})
		selectors, stalwartDomains, unresolved, e := stalwartTOML(data)
		if e != nil {
			if errors.Is(e, ErrDKIMConfigCap) {
				truncated = true
				addIssue(path, report.UncheckedTruncated, e.Error())
			} else {
				addIssue(path, report.UncheckedValueUnresolved, "Stalwart selector configuration could not be parsed")
			}
		} else {
			if unresolved {
				addIssue(path, report.UncheckedValueUnresolved, "Stalwart selector uses a runtime macro")
			}
			for _, s := range selectors {
				addSelector(found, s.Domain, s.Selector)
			}
			for _, domain := range stalwartDomains {
				domains[domain] = true
			}
		}
	}
	if len(found) > dkimSelectorCap {
		addIssue("DKIM selector configuration", report.UncheckedTruncated, "selector candidate cap exceeded")
		return DKIMSelectorDiscovery{Issues: issues, Truncated: true}
	}
	out := make([]DKIMSelector, 0, len(found))
	for _, s := range found {
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Domain == out[j].Domain {
			return out[i].Selector < out[j].Selector
		}
		return out[i].Domain < out[j].Domain
	})
	domainList := make([]string, 0, len(domains))
	for domain := range domains {
		domainList = append(domainList, domain)
	}
	sort.Strings(domainList)
	return DKIMSelectorDiscovery{Selectors: out, Domains: domainList, Issues: issues, Truncated: truncated}
}

func parseOpenDKIMDomains(raw string) ([]string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, false
	}
	if strings.HasPrefix(strings.ToLower(raw), "csl:") {
		raw = raw[len("csl:"):]
	}
	if isIndirectDomain(raw) {
		return nil, raw != ""
	}
	found := map[string]bool{}
	unresolved := false
	for _, item := range strings.Split(raw, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		if isIndirectDomain(item) || hasDynamicValue(item) {
			unresolved = true
			continue
		}
		clean, ok := names.Clean(item)
		if !ok || !strings.Contains(clean, ".") {
			unresolved = true
			continue
		}
		found[clean] = true
	}
	domains := make([]string, 0, len(found))
	for domain := range found {
		domains = append(domains, domain)
	}
	sort.Strings(domains)
	return domains, unresolved
}

func OpenDKIMConfig(data []byte) (domain, selector, keyTable string, err error) {
	lines, err := boundedLines(data)
	if err != nil {
		return "", "", "", err
	}
	for _, line := range lines {
		f := strings.Fields(stripComment(line))
		if len(f) < 2 {
			continue
		}
		switch strings.ToLower(f[0]) {
		case "domain":
			domain = unquote(strings.Join(f[1:], ""))
		case "selector":
			selector = unquote(f[1])
		case "keytable":
			keyTable = unquote(f[1])
		}
	}
	return
}

func OpenDKIMKeyTable(data []byte) ([]DKIMSelector, error) {
	selectors, _, _, err := openDKIMKeyTable(data)
	return selectors, err
}

func openDKIMKeyTable(data []byte) ([]DKIMSelector, []string, bool, error) {
	lines, err := boundedLines(data)
	if err != nil {
		return nil, nil, false, err
	}
	out := make([]DKIMSelector, 0)
	domains := map[string]bool{}
	unresolved := false
	for _, line := range lines {
		f := strings.Fields(stripComment(line))
		if len(f) < 2 {
			continue
		}
		parts := strings.Split(f[1], ":")
		if len(parts) != 3 {
			continue
		}
		domain := strings.TrimPrefix(parts[0], "*@")
		selector := parts[1]
		if hasDynamicValue(domain) {
			unresolved = true
			continue
		}
		if validSelectorDomain(domain) {
			domain = strings.ToLower(strings.TrimSuffix(domain, "."))
			domains[domain] = true
			if hasDynamicValue(selector) {
				unresolved = true
				continue
			}
			if validSelector(selector) {
				out = append(out, DKIMSelector{domain, selector})
			}
			if len(out) > dkimSelectorCap {
				return nil, nil, unresolved, ErrDKIMConfigCap
			}
		}
	}
	domainList := make([]string, 0, len(domains))
	for domain := range domains {
		domainList = append(domainList, domain)
	}
	sort.Strings(domainList)
	return out, domainList, unresolved, nil
}

func RspamdUCL(data []byte) ([]DKIMSelector, error) {
	selectors, _, _, err := rspamdUCL(data)
	return selectors, err
}

func rspamdUCL(data []byte) ([]DKIMSelector, []string, bool, error) {
	lines, err := boundedLines(data)
	if err != nil {
		return nil, nil, false, err
	}
	out := make([]DKIMSelector, 0)
	domains := map[string]bool{}
	unresolved := false
	domain := ""
	depth, domainDepth := 0, 0
	for _, line := range lines {
		l := strings.TrimSpace(stripComment(line))
		if strings.HasPrefix(l, "domain") && strings.Contains(l, "{") {
			domain = ""
			domainDepth = depth + 1
			depth += braceDelta(l)
			continue
		}
		if domainDepth > 0 && depth == domainDepth && domain == "" && strings.Contains(l, "{") {
			if i := strings.IndexByte(l, '{'); i >= 0 {
				candidate := unquote(strings.TrimSpace(strings.Trim(l[:i], "{} \t")))
				if validSelectorDomain(candidate) {
					domain = strings.ToLower(strings.TrimSuffix(candidate, "."))
					domains[domain] = true
				}
			}
		}
		if strings.HasPrefix(l, "selector") && strings.Contains(l, "=") {
			value := uclValue(l)
			if domain != "" && validSelector(value) {
				out = append(out, DKIMSelector{Domain: domain, Selector: value})
				if len(out) > dkimSelectorCap {
					return nil, nil, unresolved, ErrDKIMConfigCap
				}
			} else if value != "" {
				unresolved = true
			}
		}
		depth += braceDelta(l)
		if depth < 0 {
			return nil, nil, unresolved, ErrDKIMConfigInvalid
		}
		if domainDepth > 0 && depth <= domainDepth {
			domain = ""
		}
		if domainDepth > 0 && depth < domainDepth {
			domainDepth = 0
		}
	}
	if depth != 0 || domainDepth != 0 {
		return nil, nil, unresolved, ErrDKIMConfigInvalid
	}
	domainList := make([]string, 0, len(domains))
	for domain := range domains {
		domainList = append(domainList, domain)
	}
	sort.Strings(domainList)
	return out, domainList, unresolved, nil
}

func StalwartTOML(data []byte) ([]DKIMSelector, error) {
	selectors, _, _, err := stalwartTOML(data)
	return selectors, err
}

func stalwartTOML(data []byte) ([]DKIMSelector, []string, bool, error) {
	lines, err := boundedLines(data)
	if err != nil {
		return nil, nil, false, err
	}
	out := make([]DKIMSelector, 0)
	domains := map[string]bool{}
	unresolved := false
	section, domain, selector := "", "", ""
	flush := func() {
		if strings.HasPrefix(section, "signature.") && validSelectorDomain(domain) {
			domain = strings.ToLower(strings.TrimSuffix(domain, "."))
			domains[domain] = true
			if validSelector(selector) {
				out = append(out, DKIMSelector{domain, selector})
			}
		}
	}
	for _, line := range lines {
		l := strings.TrimSpace(stripComment(line))
		if strings.HasPrefix(l, "[") && strings.HasSuffix(l, "]") {
			flush()
			section = strings.Trim(l, "[]")
			domain, selector = "", ""
			continue
		}
		parts := strings.SplitN(l, "=", 2)
		if len(parts) != 2 {
			continue
		}
		key, value := strings.TrimSpace(parts[0]), unquote(strings.TrimSpace(parts[1]))
		if key == "domain" {
			domain = value
			unresolved = unresolved || (strings.HasPrefix(section, "signature.") && hasDynamicValue(value))
		}
		if key == "selector" {
			selector = value
			unresolved = unresolved || (strings.HasPrefix(section, "signature.") && hasDynamicValue(value))
		}
	}
	flush()
	if len(out) > dkimSelectorCap {
		return nil, nil, unresolved, ErrDKIMConfigCap
	}
	domainList := make([]string, 0, len(domains))
	for domain := range domains {
		domainList = append(domainList, domain)
	}
	sort.Strings(domainList)
	return out, domainList, unresolved, nil
}

func boundedLines(data []byte) ([]string, error) {
	if len(data) > dkimConfigBytes {
		return nil, ErrDKIMConfigCap
	}
	scan := bufio.NewScanner(strings.NewReader(string(data)))
	scan.Buffer(make([]byte, 1024), dkimLineBytes)
	out := make([]string, 0)
	for scan.Scan() {
		out = append(out, scan.Text())
		if len(out) > dkimLineCount {
			return nil, ErrDKIMConfigCap
		}
	}
	if err := scan.Err(); err != nil {
		return nil, fmt.Errorf("%w: line cap", ErrDKIMConfigCap)
	}
	return out, nil
}
func stripComment(s string) string {
	if i := strings.IndexByte(s, '#'); i >= 0 {
		return s[:i]
	}
	return s
}
func unquote(s string) string { return strings.Trim(strings.TrimSpace(s), "\"'") }
func uclValue(s string) string {
	_, v, ok := strings.Cut(s, "=")
	if !ok {
		return ""
	}
	v = strings.TrimSpace(v)
	v = strings.TrimSuffix(v, ";")
	return unquote(v)
}
func braceDelta(s string) int {
	delta := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '{' {
			delta++
		}
		if s[i] == '}' {
			delta--
		}
	}
	return delta
}
func validSelector(s string) bool {
	if len(s) == 0 || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range label {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

func ValidDKIMSelector(s string) bool { return validSelector(s) }

func validSelectorDomain(s string) bool { _, ok := names.Clean(s); return ok }

func isIndirectDomain(s string) bool {
	lower := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(lower, "list:") || strings.HasPrefix(lower, "file:") || strings.HasPrefix(lower, "refile:") || strings.HasPrefix(lower, "/")
}

func hasDynamicValue(s string) bool {
	return strings.Contains(s, "%{") || strings.Contains(s, "}%") || strings.Contains(s, "$")
}

func openDKIMTablePath(spec string) (string, bool) {
	spec = strings.TrimSpace(spec)
	lower := strings.ToLower(spec)
	if strings.HasPrefix(lower, "dsn:") || strings.HasPrefix(lower, "ldap:") {
		return "", false
	}
	for _, prefix := range []string{"file:", "refile:"} {
		if strings.HasPrefix(strings.ToLower(spec), prefix) {
			spec = spec[len(prefix):]
			break
		}
	}
	if !strings.HasPrefix(spec, "/") {
		spec = path.Join("/etc/opendkim", spec)
	}
	spec = path.Clean(spec)
	return spec, strings.HasPrefix(spec, "/etc/opendkim/") || strings.HasPrefix(spec, "/etc/dkimkeys/")
}

func addSelector(dst map[string]DKIMSelector, domain, selector string) {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	selector = strings.ToLower(selector)
	if validSelectorDomain(domain) && validSelector(selector) {
		dst[domain+"\x00"+selector] = DKIMSelector{domain, selector}
	}
}
