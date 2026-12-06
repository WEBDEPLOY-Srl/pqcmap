// SPDX-License-Identifier: Apache-2.0

// Package caddyfile reads the TLS settings of a Caddy configuration: the
// global key_type option and, per site block, the tls directive's curves,
// protocols and key_type subdirectives, following import (files and
// snippets). Caddy JSON configurations are read the same way from
// apps.tls.automation.policies and the HTTP servers' TLS connection
// policies. Site addresses are only used as labels.
package caddyfile

import (
	"errors"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
)

// Directive is the closed set of Caddyfile directives and options the parser
// interprets, besides import (see isImport).
type Directive string

const (
	DirectiveTLS       Directive = "tls"
	DirectiveCurves    Directive = "curves"
	DirectiveProtocols Directive = "protocols"
	DirectiveKeyType   Directive = "key_type"
	DirectiveLoad      Directive = "load"
)

var directives = []Directive{DirectiveTLS, DirectiveCurves, DirectiveProtocols, DirectiveKeyType, DirectiveLoad}

// importDirective is matched by isImport only. It stays an untyped constant
// because discover/names declares the same keyword untyped, and the policy
// test allows a closed-set value only in typed constant declarations.
const importDirective = "import"

func isImport(word string) bool { return word == importDirective }

var errUnknown = errors.New("unknown value")

// ParseDirective maps a directive name to a Directive.
func ParseDirective(raw string) (Directive, error) {
	for _, d := range directives {
		if raw == string(d) {
			return d, nil
		}
	}
	return "", errUnknown
}

// Curve is the closed set of Caddy curve names.
type Curve string

const (
	CurveX25519MLKEM768 Curve = "x25519mlkem768"
	CurveX25519         Curve = "x25519"
	CurveSecp256r1      Curve = "secp256r1"
	CurveSecp384r1      Curve = "secp384r1"
	CurveSecp521r1      Curve = "secp521r1"
)

var curves = []Curve{CurveX25519MLKEM768, CurveX25519, CurveSecp256r1, CurveSecp384r1, CurveSecp521r1}

// ParseCurve maps a Caddy curve name to a Curve.
func ParseCurve(raw string) (Curve, error) {
	for _, c := range curves {
		if strings.ToLower(raw) == string(c) {
			return c, nil
		}
	}
	return "", errUnknown
}

// KeyType is the closed set of Caddy certificate key types.
type KeyType string

const (
	KeyTypeUnset   KeyType = ""
	KeyTypeEd25519 KeyType = "ed25519"
	KeyTypeP256    KeyType = "p256"
	KeyTypeP384    KeyType = "p384"
	KeyTypeRSA2048 KeyType = "rsa2048"
	KeyTypeRSA4096 KeyType = "rsa4096"
)

// ParseKeyType maps a key_type value to a KeyType.
func ParseKeyType(raw string) (KeyType, error) {
	for _, k := range []KeyType{KeyTypeEd25519, KeyTypeP256, KeyTypeP384, KeyTypeRSA2048, KeyTypeRSA4096} {
		if strings.ToLower(raw) == string(k) {
			return k, nil
		}
	}
	return "", errUnknown
}

// Protocol is the closed set of Caddy TLS protocol versions.
type Protocol string

const (
	ProtocolUnset Protocol = ""
	ProtocolTLS12 Protocol = "tls1.2"
	ProtocolTLS13 Protocol = "tls1.3"
)

// ParseProtocol maps a protocols value to a Protocol.
func ParseProtocol(raw string) (Protocol, error) {
	switch Protocol(strings.ToLower(raw)) {
	case ProtocolTLS12:
		return ProtocolTLS12, nil
	case ProtocolTLS13:
		return ProtocolTLS13, nil
	}
	return "", errUnknown
}

// Site is the TLS configuration of one site block (or one JSON policy).
type Site struct {
	Label string
	// CurvesSet is true when a curves subdirective was given; Curves holds
	// the recognised names and Unknown the rest (placeholders, typos).
	CurvesSet   bool
	Curves      []Curve
	KeyType     KeyType
	KeyTypeSet  bool
	ManualCert  bool
	MinProtocol Protocol
	Unknown     []string
	// CurvesUnknown, KeyTypeUnknown and ProtocolsUnknown mark a dimension
	// with a value the audit cannot resolve (a {$VAR} placeholder, a typo,
	// a missing value); its grade is withheld.
	CurvesUnknown    bool
	KeyTypeUnknown   bool
	ProtocolsUnknown bool
	keyTypeLocal     bool
}

// Config is the parse result.
type Config struct {
	GlobalKeyType KeyType
	// GlobalKeyTypeUnknown marks a global key_type the audit cannot resolve.
	GlobalKeyTypeUnknown bool
	Sites                []Site
	// KeyTypePolicies carries Caddy JSON automation policies, which set key
	// types independently of the connection policies in Sites.
	KeyTypePolicies []Site
	JSON            bool
	Problems        []Problem
	Files           []string
}

// ProblemKind says why part of a configuration could not be read.
type ProblemKind string

const (
	ProblemUnbalancedBraces ProblemKind = "unbalanced_braces"
	ProblemUnbalancedQuotes ProblemKind = "unbalanced_quotes"
	ProblemImportDepth      ProblemKind = "import_depth_exceeded"
	ProblemImportLimit      ProblemKind = "import_file_limit"
	ProblemInvalidJSON      ProblemKind = "invalid_json"
	ProblemTooManySites     ProblemKind = "too_many_sites"
	ProblemParseBudget      ProblemKind = "parse_budget_exceeded"
	ProblemImportUnreadable ProblemKind = "import_unreadable"
	ProblemImportMissing    ProblemKind = "import_not_found"
)

// Incomplete reports whether the configuration was only partly read: any
// recorded problem means some sites or settings may be missing, so no grade
// may rest on the parse.
func (c Config) Incomplete() bool { return len(c.Problems) > 0 }

// Problem locates a failure by file and line; it never carries content.
type Problem struct {
	File string
	Line int
	Kind ProblemKind
}

// Source reads configuration files for the parser. ReadFile returns an
// error wrapping fs.ErrNotExist for a missing file and another error for a
// file that exists but could not be read; Glob returns an error when the
// expansion was blocked or truncated. The source records the reason.
type Source interface {
	ReadFile(path string) ([]byte, error)
	Glob(pattern string) ([]string, error)
}

const (
	maxDepth    = 10
	maxFiles    = 64
	maxSites    = 256
	maxProblems = 32
	// One parse budget covers every token read from any file and every
	// token emitted by import and snippet expansion, with the bytes of
	// substituted text counted separately; maxSnippetArgs bounds the
	// arguments of one snippet import.
	maxParseTokens = 1 << 16
	maxParseBytes  = 4 << 20
	maxSnippetArgs = 32
)

type token struct {
	text   string
	line   int
	quoted bool
}

type line struct {
	tokens []token
	file   string
}

func (l line) word(i int) string {
	if i < len(l.tokens) {
		return l.tokens[i].text
	}
	return ""
}

func (l line) opens() bool {
	n := len(l.tokens)
	return n > 0 && !l.tokens[n-1].quoted && l.tokens[n-1].text == "{"
}

func (l line) closes() bool {
	return len(l.tokens) == 1 && !l.tokens[0].quoted && l.tokens[0].text == "}"
}

// tokenize splits a Caddyfile into lines of tokens. Quoted tokens use
// double quotes with backslash escapes or backticks; "#" starts a comment at
// the start of a token. More than limit tokens is a parse_budget_exceeded
// problem and nothing of the file is used.
func tokenize(data []byte, file string, limit int) ([]line, int, *Problem) {
	var out []line
	var cur []token
	text := string(data)
	lineNo := 1
	count := 0
	flush := func() {
		if len(cur) > 0 {
			out = append(out, line{tokens: cur, file: file})
			cur = nil
		}
	}
	for i := 0; i < len(text); {
		c := text[i]
		switch {
		case c == '\n':
			flush()
			lineNo++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case c == '#':
			for i < len(text) && text[i] != '\n' {
				i++
			}
		case c == '"' || c == '`':
			start := lineNo
			var b strings.Builder
			i++
			closed := false
			for i < len(text) {
				ch := text[i]
				if c == '"' && ch == '\\' && i+1 < len(text) {
					b.WriteByte(text[i+1])
					i += 2
					continue
				}
				if ch == c {
					closed = true
					i++
					break
				}
				if ch == '\n' {
					lineNo++
				}
				b.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, count, &Problem{File: file, Line: start, Kind: ProblemUnbalancedQuotes}
			}
			cur = append(cur, token{text: b.String(), line: start, quoted: true})
			count++
		default:
			start := i
			for i < len(text) && !strings.ContainsRune(" \t\r\n", rune(text[i])) {
				i++
			}
			cur = append(cur, token{text: text[start:i], line: lineNo})
			count++
		}
		if count > limit {
			return nil, count, &Problem{File: file, Line: lineNo, Kind: ProblemParseBudget}
		}
	}
	flush()
	return out, count, nil
}

// block is a parsed directive with an optional nested block.
type block struct {
	head     line
	children []block
}

type parser struct {
	src      Source
	cfg      Config
	files    int
	snippets map[string][]line
	// tokens and bytes are what remains of the parse budget; exhausted is
	// set once it runs out, and every expansion stops.
	tokens, bytes int
	exhausted     bool
}

func newParser(src Source) *parser {
	return &parser{src: src, snippets: map[string][]line{}, tokens: maxParseTokens, bytes: maxParseBytes}
}

// exhaust records the budget problem once and stops the parse.
func (p *parser) exhaust(file string, ln int) {
	if !p.exhausted {
		p.exhausted = true
		p.problem(file, ln, ProblemParseBudget)
	}
}

// spend charges the budget; false means it is exhausted.
func (p *parser) spend(tokens, bytes int, file string, ln int) bool {
	if p.exhausted {
		return false
	}
	p.tokens -= tokens
	p.bytes -= bytes
	if p.tokens < 0 || p.bytes < 0 {
		p.exhaust(file, ln)
		return false
	}
	return true
}

func lineCost(l line) (tokens, bytes int) {
	for _, t := range l.tokens {
		bytes += len(t.text)
	}
	return len(l.tokens), bytes
}

func lineNumber(l line) int {
	if len(l.tokens) > 0 {
		return l.tokens[0].line
	}
	return 0
}

func (p *parser) problem(file string, ln int, kind ProblemKind) {
	if len(p.cfg.Problems) < maxProblems {
		p.cfg.Problems = append(p.cfg.Problems, Problem{File: file, Line: ln, Kind: kind})
	}
}

// readStatus says why a file yielded no lines: it was missing, could not be
// read (both reported by the caller as a partial parse), or a problem was
// already recorded.
type readStatus int

const (
	readOK readStatus = iota
	readMissing
	readFailed
	readStopped
)

func (p *parser) read(name string) ([]line, readStatus) {
	if p.files >= maxFiles {
		p.problem(name, 0, ProblemImportLimit)
		return nil, readStopped
	}
	if p.exhausted {
		return nil, readStopped
	}
	data, err := p.src.ReadFile(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, readMissing
	case err != nil:
		return nil, readFailed
	}
	p.files++
	p.cfg.Files = append(p.cfg.Files, name)
	lines, count, prob := tokenize(data, name, p.tokens)
	if prob != nil {
		if prob.Kind == ProblemParseBudget {
			p.exhaust(prob.File, prob.Line)
		} else {
			p.problem(prob.File, prob.Line, prob.Kind)
		}
		return nil, readStopped
	}
	if !p.spend(count, len(data), name, 0) {
		return nil, readStopped
	}
	return lines, readOK
}

// expand splices import directives: a snippet name or a file glob relative
// to the importing file. Snippet arguments replace {args[N]} and {args.N}.
func (p *parser) expand(lines []line, depth int) []line {
	var out []line
	for _, l := range lines {
		if p.exhausted {
			return out
		}
		if !isImport(l.word(0)) || len(l.tokens) < 2 || l.opens() {
			tokens, bytes := lineCost(l)
			if !p.spend(tokens, bytes, l.file, lineNumber(l)) {
				return out
			}
			out = append(out, l)
			continue
		}
		if depth >= maxDepth {
			p.problem(l.file, l.tokens[0].line, ProblemImportDepth)
			continue
		}
		name := l.word(1)
		args := l.tokens[2:]
		if snippet, ok := p.snippets[name]; ok {
			if len(args) > maxSnippetArgs {
				p.exhaust(l.file, l.tokens[0].line)
				return out
			}
			body, ok := p.substitute(snippet, args)
			if !ok {
				return out
			}
			out = append(out, p.expand(body, depth+1)...)
			continue
		}
		pattern := name
		if !strings.HasPrefix(pattern, "/") {
			pattern = path.Join(path.Dir(l.file), pattern)
		}
		var names []string
		if strings.ContainsAny(pattern, "*?[") {
			var err error
			if names, err = p.src.Glob(pattern); err != nil {
				// A blocked or truncated expansion leaves imports unread.
				p.problem(l.file, l.tokens[0].line, ProblemImportUnreadable)
			}
		} else {
			names = []string{path.Clean(pattern)}
		}
		for _, n := range names {
			imported, st := p.read(n)
			switch st {
			case readMissing:
				// Caddy refuses a configuration whose import file is missing.
				p.problem(l.file, l.tokens[0].line, ProblemImportMissing)
			case readFailed:
				p.problem(l.file, l.tokens[0].line, ProblemImportUnreadable)
			}
			if st != readOK {
				continue
			}
			p.collectSnippets(imported)
			out = append(out, p.expand(stripSnippets(imported), depth+1)...)
		}
	}
	return out
}

// substitute copies a snippet with {args[N]} and {args.N} replaced in one
// pass (replacement text is not scanned again). The size of every
// substituted token is computed and charged before it is built, so nested
// snippets cannot grow text or line counts without bound.
func (p *parser) substitute(lines []line, args []token) ([]line, bool) {
	var pairs []string
	for n, a := range args {
		pairs = append(pairs, "{args["+strconv.Itoa(n)+"]}", a.text, "{args."+strconv.Itoa(n)+"}", a.text)
	}
	replacer := strings.NewReplacer(pairs...)
	out := make([]line, 0, len(lines))
	for _, l := range lines {
		toks := make([]token, len(l.tokens))
		// Sizes are computed in int64: on 32-bit platforms a count times a
		// length can overflow int, wrap below the budget and let Replace
		// build a huge string.
		var bytes int64
		for j, t := range l.tokens {
			size := int64(len(t.text))
			for k := 0; k < len(pairs); k += 2 {
				size += int64(strings.Count(t.text, pairs[k])) * int64(len(pairs[k+1])-len(pairs[k]))
				if size > maxParseBytes {
					break
				}
			}
			bytes += size
			if size > maxParseBytes || bytes > int64(p.bytes) {
				p.exhaust(l.file, t.line)
				return nil, false
			}
			if len(pairs) > 0 {
				t.text = replacer.Replace(t.text)
			}
			toks[j] = t
		}
		if !p.spend(len(toks), int(bytes), l.file, lineNumber(l)) {
			return nil, false
		}
		out = append(out, line{tokens: toks, file: l.file})
	}
	return out, true
}

func isSnippetKey(l line) bool {
	w := l.word(0)
	return len(l.tokens) == 2 && l.opens() && len(w) > 2 && w[0] == '(' && w[len(w)-1] == ')'
}

// collectSnippets records the top-level "(name) { ... }" blocks of lines.
func (p *parser) collectSnippets(lines []line) {
	for i := 0; i < len(lines); i++ {
		if !isSnippetKey(lines[i]) {
			continue
		}
		name := strings.Trim(lines[i].word(0), "()")
		end := matchingClose(lines, i)
		if end < 0 {
			return
		}
		p.snippets[name] = append([]line(nil), lines[i+1:end]...)
		i = end
	}
}

func stripSnippets(lines []line) []line {
	var out []line
	for i := 0; i < len(lines); i++ {
		if isSnippetKey(lines[i]) {
			end := matchingClose(lines, i)
			if end < 0 {
				return out
			}
			i = end
			continue
		}
		out = append(out, lines[i])
	}
	return out
}

func matchingClose(lines []line, open int) int {
	depth := 0
	for j := open; j < len(lines); j++ {
		if lines[j].opens() {
			depth++
		}
		if lines[j].closes() {
			depth--
			if depth == 0 {
				return j
			}
		}
	}
	return -1
}

// maxNesting bounds the depth of nested blocks.
const maxNesting = 64

// nest turns lines into blocks; ok is false on unbalanced braces or nesting
// deeper than maxNesting.
func nest(lines []line, i int, inner bool) ([]block, int, bool) {
	return nestDepth(lines, i, inner, 0)
}

func nestDepth(lines []line, i int, inner bool, depth int) ([]block, int, bool) {
	if depth > maxNesting {
		return nil, i, false
	}
	var out []block
	for i < len(lines) {
		l := lines[i]
		if l.closes() {
			if !inner {
				return out, i + 1, false
			}
			return out, i + 1, true
		}
		b := block{head: l}
		i++
		if l.opens() {
			children, next, ok := nestDepth(lines, i, true, depth+1)
			if !ok {
				return out, next, false
			}
			b.children = children
			i = next
		}
		out = append(out, b)
	}
	return out, i, !inner
}

// ParseCaddyfile reads a Caddyfile and every file it imports.
func ParseCaddyfile(src Source, main string) Config {
	p := newParser(src)
	lines, st := p.read(main)
	if st != readOK {
		return p.cfg
	}
	p.collectSnippets(lines)
	lines = p.expand(stripSnippets(lines), 0)
	lines = joinAddressLines(lines)
	blocks, _, ok := nest(lines, 0, false)
	if !ok {
		p.problem(main, 0, ProblemUnbalancedBraces)
		return p.cfg
	}
	start := 0
	if len(blocks) > 0 && len(blocks[0].head.tokens) == 1 && blocks[0].head.opens() {
		p.globalOptions(blocks[0].children)
		start = 1
	}
	if start < len(blocks) && !blocks[start].head.opens() {
		// A single site without braces: its first line holds the addresses
		// and every following line is one of its directives.
		p.site(blocks[start].head.tokens, blocks[start+1:])
		return p.cfg
	}
	for _, b := range blocks[start:] {
		if b.head.opens() {
			p.site(b.head.tokens[:len(b.head.tokens)-1], b.children)
		}
	}
	return p.cfg
}

// joinAddressLines merges site address lines that end in a comma.
func joinAddressLines(lines []line) []line {
	var out []line
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		for len(l.tokens) > 0 && strings.HasSuffix(l.tokens[len(l.tokens)-1].text, ",") && !l.opens() && i+1 < len(lines) {
			i++
			l = line{tokens: append(append([]token(nil), l.tokens...), lines[i].tokens...), file: l.file}
		}
		out = append(out, l)
	}
	return out
}

func (p *parser) globalOptions(children []block) {
	for _, c := range children {
		if d, err := ParseDirective(c.head.word(0)); err == nil && d == DirectiveKeyType {
			if kt, err := ParseKeyType(c.head.word(1)); err == nil && len(c.head.tokens) == 2 {
				p.cfg.GlobalKeyType, p.cfg.GlobalKeyTypeUnknown = kt, false
			} else {
				p.cfg.GlobalKeyTypeUnknown = true
			}
		}
	}
}

// siteLabel joins the addresses of a site block, without trailing commas.
func siteLabel(keys []token) (string, bool) {
	var parts []string
	tls := false
	for _, k := range keys {
		addr := strings.TrimSuffix(k.text, ",")
		if addr == "" {
			continue
		}
		parts = append(parts, addr)
		if !strings.HasPrefix(addr, "http://") && !strings.HasSuffix(addr, ":80") {
			tls = true
		}
	}
	return strings.Join(parts, ", "), tls
}

func (p *parser) site(keys []token, children []block) {
	label, tls := siteLabel(keys)
	if label == "" || !tls || strings.HasPrefix(label, "&(") {
		return
	}
	if len(p.cfg.Sites) >= maxSites {
		p.problem("", 0, ProblemTooManySites)
		return
	}
	s := Site{Label: label}
	walkTLS(children, &s)
	p.cfg.Sites = append(p.cfg.Sites, s)
}

// walkTLS finds tls directives, also inside nested blocks such as handle.
func walkTLS(blocks []block, s *Site) {
	for _, b := range blocks {
		d, err := ParseDirective(b.head.word(0))
		if err == nil && d == DirectiveTLS {
			applyTLS(b, s)
			continue
		}
		walkTLS(b.children, s)
	}
}

func applyTLS(b block, s *Site) {
	args := b.head.tokens[1:]
	if b.head.opens() {
		args = args[:len(args)-1]
	}
	if len(args) == 2 {
		s.ManualCert = true
	}
	for _, c := range b.children {
		d, err := ParseDirective(c.head.word(0))
		if err != nil {
			continue
		}
		values := c.head.tokens[1:]
		switch d {
		case DirectiveCurves:
			s.CurvesSet = true
			if len(values) == 0 {
				s.CurvesUnknown = true
			}
			for _, v := range values {
				if curve, err := ParseCurve(v.text); err == nil {
					s.Curves = append(s.Curves, curve)
				} else {
					s.Unknown = append(s.Unknown, v.text)
					s.CurvesUnknown = true
				}
			}
		case DirectiveProtocols:
			if len(values) == 0 || len(values) > 2 {
				s.ProtocolsUnknown = true
			}
			for i, v := range values {
				proto, err := ParseProtocol(v.text)
				if err != nil {
					s.Unknown = append(s.Unknown, v.text)
					s.ProtocolsUnknown = true
					continue
				}
				if i == 0 {
					s.MinProtocol = proto
				}
			}
		case DirectiveKeyType:
			s.keyTypeLocal = true
			kt, err := ParseKeyType(c.head.word(1))
			if err != nil || len(values) != 1 {
				if len(values) > 0 {
					s.Unknown = append(s.Unknown, values[0].text)
				}
				s.KeyType, s.KeyTypeSet, s.KeyTypeUnknown = KeyTypeUnset, false, true
				continue
			}
			s.KeyType, s.KeyTypeSet, s.KeyTypeUnknown = kt, true, false
		case DirectiveLoad:
			s.ManualCert = true
		}
	}
}

// Resolve applies the global key type to sites that do not set their own.
func Resolve(cfg Config) Config {
	for i := range cfg.Sites {
		switch {
		case cfg.Sites[i].keyTypeLocal:
		case cfg.GlobalKeyTypeUnknown:
			cfg.Sites[i].KeyTypeUnknown = true
		case cfg.GlobalKeyType != KeyTypeUnset:
			cfg.Sites[i].KeyType, cfg.Sites[i].KeyTypeSet = cfg.GlobalKeyType, true
		}
	}
	sort.SliceStable(cfg.Sites, func(i, j int) bool { return cfg.Sites[i].Label < cfg.Sites[j].Label })
	if !cfg.JSON {
		cfg.KeyTypePolicies = nil
		for _, s := range cfg.Sites {
			if !s.ManualCert {
				cfg.KeyTypePolicies = append(cfg.KeyTypePolicies, s)
			}
		}
	}
	return cfg
}

// ManualCertSites lists the sites that load their own certificates, for
// which key_type does not apply.
func ManualCertSites(cfg Config) []string {
	var out []string
	for _, s := range cfg.Sites {
		if s.ManualCert {
			out = append(out, s.Label)
		}
	}
	return out
}
