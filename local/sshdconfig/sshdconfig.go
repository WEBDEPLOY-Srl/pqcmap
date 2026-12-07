// SPDX-License-Identifier: Apache-2.0

// Package sshdconfig parses the OpenSSH server configuration far enough to
// derive the key exchange and host key algorithms sshd offers: KexAlgorithms
// and HostKeyAlgorithms with their "+", "-" and "^" modifiers applied to the
// defaults of the detected release, Include (with globs), Match blocks and
// HostKey. It never reads private host keys; key types come from the public
// ".pub" files.
package sshdconfig

import (
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
)

// Paths of the default configuration.
const (
	ConfigDir     = "/etc/ssh"
	MainConfig    = ConfigDir + "/sshd_config"
	HostKeyGlob   = ConfigDir + "/ssh_host_*_key.pub"
	pubSuffix     = ".pub"
	maxDepth      = 16
	maxFiles      = 64
	maxUnparsed   = 32
	maxListLength = 64
)

// Directive is the closed set of sshd_config keywords the audit interprets.
// Values are the lower-case keyword; sshd matches keywords case-insensitively.
type Directive string

const (
	DirectiveInclude           Directive = "include"
	DirectiveMatch             Directive = "match"
	DirectiveKexAlgorithms     Directive = "kexalgorithms"
	DirectiveHostKeyAlgorithms Directive = "hostkeyalgorithms"
	DirectiveHostKey           Directive = "hostkey"
)

var directives = []Directive{DirectiveInclude, DirectiveMatch, DirectiveKexAlgorithms, DirectiveHostKeyAlgorithms, DirectiveHostKey}

// ErrUninterpreted marks a keyword the audit does not interpret.
var ErrUninterpreted = errors.New("keyword not interpreted")

// ParseDirective maps a keyword, in any case, to a Directive.
func ParseDirective(raw string) (Directive, error) {
	lower := strings.ToLower(raw)
	for _, d := range directives {
		if lower == string(d) {
			return d, nil
		}
	}
	return "", fmt.Errorf("%w: %q", ErrUninterpreted, raw)
}

// Name is the keyword as the sshd_config manual spells it.
func (d Directive) Name() string {
	switch d {
	case DirectiveInclude:
		return "Include"
	case DirectiveMatch:
		return "Match"
	case DirectiveKexAlgorithms:
		return "KexAlgorithms"
	case DirectiveHostKeyAlgorithms:
		return "HostKeyAlgorithms"
	case DirectiveHostKey:
		return "HostKey"
	}
	return ""
}

// Problem is why a directive was not interpreted.
type Problem string

const (
	ProblemInMatchBlock      Problem = "not_allowed_in_match_block"
	ProblemMissingValue      Problem = "missing_value"
	ProblemExtraArgs         Problem = "extra_arguments"
	ProblemBadQuoting        Problem = "unbalanced_quotes"
	ProblemBadValue          Problem = "invalid_value"
	ProblemIncludeDepth      Problem = "include_depth_exceeded"
	ProblemIncludeLimit      Problem = "include_file_limit"
	ProblemIncludeUnreadable Problem = "include_unreadable"
)

// Source reads configuration files for the parser. ReadFile returns an
// error wrapping fs.ErrNotExist for a missing file and another error for a
// file that exists but could not be read; Glob returns an error when the
// expansion was blocked or truncated. The source records the reason.
type Source interface {
	ReadFile(path string) ([]byte, error)
	Glob(pattern string) ([]string, error)
}

// Setting is the first value of a single-valued directive.
type Setting struct {
	Value string
	File  string
	Line  int
}

// Unparsed is a relevant directive the parser could not interpret. It never
// carries the line's content, only its location and keyword.
type Unparsed struct {
	Directive Directive
	File      string
	Line      int
	Problem   Problem
}

// Config is the parse result.
type Config struct {
	KexAlgorithms     *Setting
	HostKeyAlgorithms *Setting
	HostKeys          []Setting
	Unparsed          []Unparsed
	UnparsedOmitted   int
	Files             []string
	// Incomplete is set when an Include could not be followed completely
	// (an unreadable file or directory, the depth or file limit): the
	// effective lists may then depend on settings that were never read.
	Incomplete bool
}

type parser struct {
	src   Source
	cfg   Config
	files int
}

// Parse reads main and every file it includes, in order. A keyword's first
// value wins, as in sshd; HostKey accumulates.
func Parse(src Source, main string) Config {
	p := &parser{src: src}
	_ = p.file(main, 0, false)
	return p.cfg
}

func (p *parser) unparsed(d Directive, file string, line int, problem Problem) {
	if len(p.cfg.Unparsed) >= maxUnparsed {
		p.cfg.UnparsedOmitted++
		return
	}
	p.cfg.Unparsed = append(p.cfg.Unparsed, Unparsed{Directive: d, File: file, Line: line, Problem: problem})
}

// incomplete records an Include that could not be followed completely.
func (p *parser) incomplete(from string, line int, problem Problem) {
	p.cfg.Incomplete = true
	p.unparsed(DirectiveInclude, from, line, problem)
}

func (p *parser) file(name string, depth int, inMatch bool) error {
	data, err := p.src.ReadFile(name)
	if err != nil {
		return err
	}
	p.files++
	p.cfg.Files = append(p.cfg.Files, name)
	for i, raw := range strings.Split(string(data), "\n") {
		number := i + 1
		keyword, args, err := splitLine(strings.TrimSuffix(raw, "\r"))
		if keyword == "" {
			continue
		}
		d, derr := ParseDirective(keyword)
		if derr != nil {
			continue
		}
		if err != nil {
			p.unparsed(d, name, number, ProblemBadQuoting)
			continue
		}
		switch d {
		case DirectiveMatch:
			inMatch = true
		case DirectiveInclude:
			if len(args) == 0 {
				p.unparsed(d, name, number, ProblemMissingValue)
				continue
			}
			p.include(args, name, number, depth, inMatch)
		case DirectiveKexAlgorithms, DirectiveHostKeyAlgorithms, DirectiveHostKey:
			p.setting(d, args, name, number, inMatch)
		}
	}
	return nil
}

func (p *parser) include(args []string, from string, line, depth int, inMatch bool) {
	for _, arg := range args {
		target := arg
		if !strings.HasPrefix(target, "/") {
			target = ConfigDir + "/" + target
		}
		target = path.Clean(target)
		var names []string
		if strings.ContainsAny(target, "*?[") {
			var err error
			if names, err = p.src.Glob(target); err != nil {
				p.incomplete(from, line, ProblemIncludeUnreadable)
			}
		} else {
			names = []string{target}
		}
		for _, n := range names {
			switch {
			case depth+1 > maxDepth:
				p.incomplete(from, line, ProblemIncludeDepth)
				return
			case p.files >= maxFiles:
				p.incomplete(from, line, ProblemIncludeLimit)
				return
			}
			// Match state ends with the included file, as in sshd. A
			// missing file is skipped, as sshd skips it.
			if err := p.file(n, depth+1, inMatch); err != nil && !errors.Is(err, fs.ErrNotExist) {
				p.incomplete(from, line, ProblemIncludeUnreadable)
			}
		}
	}
}

func (p *parser) setting(d Directive, args []string, file string, line int, inMatch bool) {
	switch {
	case inMatch:
		p.unparsed(d, file, line, ProblemInMatchBlock)
		return
	case len(args) == 0:
		p.unparsed(d, file, line, ProblemMissingValue)
		return
	case len(args) > 1:
		p.unparsed(d, file, line, ProblemExtraArgs)
		return
	}
	value := args[0]
	s := Setting{Value: value, File: file, Line: line}
	switch d {
	case DirectiveHostKey:
		p.cfg.HostKeys = append(p.cfg.HostKeys, s)
	case DirectiveKexAlgorithms:
		if !validList(value) {
			p.unparsed(d, file, line, ProblemBadValue)
		} else if p.cfg.KexAlgorithms == nil {
			p.cfg.KexAlgorithms = &s
		}
	case DirectiveHostKeyAlgorithms:
		if !validList(value) {
			p.unparsed(d, file, line, ProblemBadValue)
		} else if p.cfg.HostKeyAlgorithms == nil {
			p.cfg.HostKeyAlgorithms = &s
		}
	}
}

// validList accepts an optional modifier followed by comma-separated
// algorithm names or wildcard patterns.
func validList(v string) bool {
	if v != "" && strings.ContainsRune("+-^", rune(v[0])) {
		v = v[1:]
	}
	if v == "" {
		return false
	}
	items := strings.Split(v, ",")
	if len(items) > maxListLength {
		return false
	}
	for _, item := range items {
		if item == "" || !algorithmName(item) {
			return false
		}
	}
	return true
}

func algorithmName(s string) bool {
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.ContainsRune("@.-_*?", c):
		default:
			return false
		}
	}
	return len(s) <= 128
}

var errQuote = errors.New("unbalanced quotes")

// splitLine splits one configuration line like sshd: the keyword ends at
// whitespace or "=", one "=" may separate it from the arguments, arguments
// honour single and double quotes and backslash escapes, and an unquoted
// argument starting with "#" ends the line.
func splitLine(line string) (string, []string, error) {
	s := strings.TrimLeft(line, " \t")
	if s == "" || s[0] == '#' {
		return "", nil, nil
	}
	end := strings.IndexAny(s, " \t=")
	if end < 0 {
		return s, nil, nil
	}
	keyword := s[:end]
	rest := strings.TrimLeft(s[end:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	var args []string
	for {
		rest = strings.TrimLeft(rest, " \t")
		if rest == "" || rest[0] == '#' {
			return keyword, args, nil
		}
		var b strings.Builder
		var quote byte
		i := 0
		for ; i < len(rest); i++ {
			c := rest[i]
			if c == '\\' && i+1 < len(rest) {
				i++
				b.WriteByte(rest[i])
				continue
			}
			if quote != 0 {
				if c == quote {
					quote = 0
				} else {
					b.WriteByte(c)
				}
				continue
			}
			if c == '"' || c == '\'' {
				quote = c
				continue
			}
			if c == ' ' || c == '\t' {
				break
			}
			b.WriteByte(c)
		}
		if quote != 0 {
			return keyword, args, errQuote
		}
		args = append(args, b.String())
		rest = rest[i:]
	}
}

// Effective applies a KexAlgorithms or HostKeyAlgorithms setting to the
// defaults: "+" appends, "-" removes (wildcards allowed), "^" prepends and a
// plain list replaces the defaults, with wildcards expanded against known.
// fromDefaults reports whether the defaults contributed to the result.
func Effective(s *Setting, defaults, known []string) (list []string, explicit, fromDefaults bool) {
	if s == nil {
		return append([]string(nil), defaults...), false, true
	}
	value := s.Value
	var modifier byte
	if value != "" && strings.ContainsRune("+-^", rune(value[0])) {
		modifier, value = value[0], value[1:]
	}
	items := strings.Split(value, ",")
	switch modifier {
	case '+':
		return dedupe(append(append([]string(nil), defaults...), expand(items, known)...)), true, true
	case '-':
		var out []string
		for _, name := range defaults {
			if !matchesAny(name, items) {
				out = append(out, name)
			}
		}
		return out, true, true
	case '^':
		return dedupe(append(expand(items, known), defaults...)), true, true
	}
	return dedupe(expand(items, known)), true, false
}

func expand(items, known []string) []string {
	var out []string
	for _, item := range items {
		if !strings.ContainsAny(item, "*?") {
			out = append(out, item)
			continue
		}
		for _, name := range known {
			if wildcard(item, name) {
				out = append(out, name)
			}
		}
	}
	return out
}

func matchesAny(name string, patterns []string) bool {
	for _, p := range patterns {
		if wildcard(p, name) {
			return true
		}
	}
	return false
}

// wildcard implements sshd's match_pattern: "*" matches any run and "?" one
// character. It is the iterative two-pointer glob match: on a mismatch it
// only returns to the most recent "*", so the work is bounded by
// len(pattern) * len(s) instead of growing exponentially with the number of
// "*" in the pattern.
func wildcard(pattern, s string) bool {
	p, i := 0, 0
	star, mark := -1, 0
	for i < len(s) {
		switch {
		case p < len(pattern) && pattern[p] == '*':
			star, mark = p, i
			p++
		case p < len(pattern) && (pattern[p] == '?' || pattern[p] == s[i]):
			p++
			i++
		case star >= 0:
			p = star + 1
			mark++
			i = mark
		default:
			return false
		}
	}
	for p < len(pattern) && pattern[p] == '*' {
		p++
	}
	return p == len(pattern)
}

func dedupe(list []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(list))
	for _, name := range list {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// KnownKEX and KnownHostKeyAlgorithms are the names wildcards expand to.
func KnownKEX() []string               { return append([]string(nil), knownKEX...) }
func KnownHostKeyAlgorithms() []string { return append([]string(nil), knownHostKeyAlgorithms...) }

// PubKeyType returns the key type, the first field of the first key line of
// a ".pub" file, or false when there is none.
func PubKeyType(data []byte) (string, bool) {
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		field, _, _ := strings.Cut(line, " ")
		field, _, _ = strings.Cut(field, "\t")
		if field == "" || !algorithmName(field) || strings.ContainsAny(field, "*?") {
			return "", false
		}
		return field, true
	}
	return "", false
}

// HostKeyPubPaths returns the ".pub" files of the configured HostKey
// directives, or the default glob when none is set. Relative HostKey paths
// are resolved against "/", the working directory of sshd.
func HostKeyPubPaths(cfg Config) (paths []string, glob string) {
	if len(cfg.HostKeys) == 0 {
		return nil, HostKeyGlob
	}
	for _, hk := range cfg.HostKeys {
		p := hk.Value
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		paths = append(paths, path.Clean(p)+pubSuffix)
	}
	return paths, ""
}

// rsaKeyType is the ".pub" key type of RSA keys, which sshd offers under the
// rsa-sha2-* signature algorithm names.
const rsaKeyType = "ssh-rsa"

// rsaSignatureAlgorithms are the host key algorithms an RSA key can serve.
var rsaSignatureAlgorithms = []string{"rsa-sha2-512", "rsa-sha2-256", rsaKeyType}

// OfferedHostKeyAlgorithms keeps, in configured order, the algorithms of
// hostKeyAlgorithms that one of the present key types can serve. Certificate
// algorithms are dropped: HostCertificate is not modelled.
func OfferedHostKeyAlgorithms(keyTypes, hostKeyAlgorithms []string) []string {
	serves := map[string]bool{}
	for _, kt := range keyTypes {
		if kt == rsaKeyType {
			for _, alg := range rsaSignatureAlgorithms {
				serves[alg] = true
			}
			continue
		}
		serves[kt] = true
	}
	var out []string
	for _, alg := range hostKeyAlgorithms {
		if serves[alg] && !strings.Contains(alg, "-cert") {
			out = append(out, alg)
		}
	}
	return dedupe(out)
}

// SSHDT is the subset of "sshd -T" output the audit uses.
type SSHDT struct {
	KexAlgorithms     []string
	HostKeyAlgorithms []string
	HostKeys          []string
}

var ErrMalformedSSHDT = errors.New("malformed sshd -T output")

// ParseSSHDT reads "sshd -T" output: one lower-case keyword and its value per
// line. ok is false when neither algorithm list is present.
func ParseSSHDT(data []byte) (SSHDT, bool) {
	parsed, err := parseSSHDT(data)
	return parsed, err == nil
}

func parseSSHDT(data []byte) (SSHDT, error) {
	var out SSHDT
	for _, raw := range strings.Split(string(data), "\n") {
		keyword, args, err := splitLine(strings.TrimSuffix(raw, "\r"))
		if err != nil || len(args) != 1 {
			continue
		}
		d, derr := ParseDirective(keyword)
		if derr != nil {
			continue
		}
		switch d {
		case DirectiveKexAlgorithms:
			if validList(args[0]) {
				out.KexAlgorithms = strings.Split(args[0], ",")
			}
		case DirectiveHostKeyAlgorithms:
			if validList(args[0]) {
				out.HostKeyAlgorithms = strings.Split(args[0], ",")
			}
		case DirectiveHostKey:
			if strings.HasPrefix(args[0], "/") && len(out.HostKeys) < maxListLength {
				out.HostKeys = append(out.HostKeys, path.Clean(args[0]))
			}
		}
	}
	if out.KexAlgorithms == nil || out.HostKeyAlgorithms == nil {
		return out, fmt.Errorf("%w: required algorithm list missing", ErrMalformedSSHDT)
	}
	return out, nil
}

// Observation is what the sshd.config check grades. Paths are sanitized by
// the caller before they are stored here.
type Observation struct {
	FromSSHDT          bool
	ExplicitDirectives []Directive
	ListsFromDefaults  []Directive
	DefaultsVersion    Version
	DetectedVersion    Version
	VersionDetected    bool
	Selection          Selection
	Unparsed           []Unparsed
	UnparsedOmitted    int
	HostKeyTypes       []string
}
