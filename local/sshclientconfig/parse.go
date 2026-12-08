// SPDX-License-Identifier: Apache-2.0

// Package sshclientconfig parses the OpenSSH client system configuration far
// enough to derive the key exchange and host key algorithms ssh proposes:
// KexAlgorithms and HostKeyAlgorithms with their "+", "-" and "^" modifiers
// applied to the defaults of the detected release, Include (with globs) and
// the Host and Match blocks that decide where a setting applies.
//
// Only the plain subset is graded. A grade-relevant value that is quoted,
// escaped or built from variables is withheld, never guessed. The first value
// ssh obtains for a keyword wins, as in ssh_config(5); a "Match final all"
// block is evaluated in the final pass, after every global value.
package sshclientconfig

import (
	"bytes"
	"errors"
	"io/fs"
	"path"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/WEBDEPLOY-Srl/pqcmap/local/sshdconfig"
)

// Paths of the default configuration.
const (
	ConfigDir  = "/etc/ssh"
	MainConfig = ConfigDir + "/ssh_config"
)

// The aggregate work budget of one parse: bytes, files, include depth, line
// length, lines and directives are counted once across the main file and
// every file it includes.
const (
	MaxBytes      = 1 << 20
	MaxFiles      = 128
	MaxDepth      = 4
	MaxLineBytes  = 64 << 10
	MaxLines      = 10000
	MaxDirectives = 10000
	maxUnparsed   = 32
)

// Sentinel errors a Source returns. A missing file is fs.ErrNotExist.
var (
	// ErrBudget is a byte, glob or file work budget that ran out.
	ErrBudget = errors.New("work budget exceeded")
	// ErrUnreadable is a file or glob the source could not read completely;
	// the source has already recorded why.
	ErrUnreadable = errors.New("not readable")
)

// Source reads the files an Include names. ReadFile returns at most limit
// bytes or ErrBudget; it wraps fs.ErrNotExist for a missing file.
type Source interface {
	ReadFile(path string, limit int64) ([]byte, error)
	Glob(pattern string) ([]string, error)
}

// Setting is the first value of a single-valued directive, shared with the
// sshd parser so the defaults table applies to both.
type Setting = sshdconfig.Setting

// Unparsed is a relevant directive the parser could not use. It never
// carries the line's content, only its location and keyword.
type Unparsed struct {
	Directive Directive
	File      string
	Line      int
	Problem   Problem
}

// Config is the parse result.
type Config struct {
	// KexAlgorithms and HostKeyAlgorithms are the effective values: the
	// first global one, else the first "Match final all" one.
	KexAlgorithms     *Setting
	HostKeyAlgorithms *Setting
	// KexUnresolved and HostKeyUnresolved are set when the effective
	// occurrence, the one ssh obtains first, could not be read (quoted,
	// escaped, variable): the dimension is withheld. A non-plain occurrence
	// that a first value already overrides changes nothing.
	KexUnresolved     bool
	HostKeyUnresolved bool
	Unparsed          []Unparsed
	Unresolved        []Unparsed
	UnparsedOmitted   int
	Files             []string
	// BlocksIgnored counts the conditional Host and Match blocks, and
	// SettingsIgnored the KexAlgorithms and HostKeyAlgorithms lines in them.
	BlocksIgnored   int
	SettingsIgnored int
	// Incomplete is set when the input could not be read completely (an
	// unreadable Include, a limit, a bad encoding): the effective lists may
	// depend on settings that were never read.
	Incomplete bool
}

// occurrence is the first value of a keyword in one pass. A value that is
// not plain text is kept as an unresolved occurrence: it still wins, because
// ssh takes the first value it obtains, but it has no usable value.
type occurrence struct {
	setting    Setting
	unresolved bool
}

// candidate holds the first occurrence of one keyword per pass.
type candidate struct{ global, final *occurrence }

func (c *candidate) offer(scope Scope, o occurrence) {
	switch {
	case scope == ScopeGlobal && c.global == nil:
		c.global = &o
	case scope == ScopeFinal && c.final == nil:
		c.final = &o
	}
}

// effective is the first global occurrence, else the first final one.
func (c *candidate) effective() *occurrence {
	if c.global != nil {
		return c.global
	}
	return c.final
}

type parser struct {
	src        Source
	cfg        Config
	kex, hka   candidate
	bytes      int
	lines      int
	directives int
	halted     bool
}

// Parse reads main, whose content the caller already holds, and every file
// it includes, in order.
func Parse(src Source, main string, data []byte) Config {
	p := &parser{src: src, bytes: len(data)}
	if len(data) > MaxBytes {
		p.halt(main, 0)
		return p.cfg
	}
	p.file(main, data, 0, ScopeGlobal)
	p.cfg.KexAlgorithms, p.cfg.KexUnresolved = p.resolve(DirectiveKexAlgorithms, p.kex.effective())
	p.cfg.HostKeyAlgorithms, p.cfg.HostKeyUnresolved = p.resolve(DirectiveHostKeyAlgorithms, p.hka.effective())
	return p.cfg
}

// resolve turns the effective occurrence into the setting, or reports it as
// unresolved when its value was not plain.
func (p *parser) resolve(d Directive, o *occurrence) (*Setting, bool) {
	switch {
	case o == nil:
		return nil, false
	case o.unresolved:
		p.unresolved(d, o.setting.File, o.setting.Line, ProblemUnresolvedValue)
		return nil, true
	}
	s := o.setting
	return &s, false
}

func (p *parser) unparsed(d Directive, file string, line int, problem Problem) {
	if len(p.cfg.Unparsed) >= maxUnparsed {
		p.cfg.UnparsedOmitted++
		return
	}
	p.cfg.Unparsed = append(p.cfg.Unparsed, Unparsed{Directive: d, File: file, Line: line, Problem: problem})
}

func (p *parser) unresolved(d Directive, file string, line int, problem Problem) {
	if len(p.cfg.Unresolved) >= maxUnparsed {
		p.cfg.UnparsedOmitted++
		return
	}
	p.cfg.Unresolved = append(p.cfg.Unresolved, Unparsed{Directive: d, File: file, Line: line, Problem: problem})
}

// incomplete records input that could not be followed completely.
func (p *parser) incomplete(d Directive, file string, line int, problem Problem) {
	p.cfg.Incomplete = true
	p.unparsed(d, file, line, problem)
}

// halt stops the parse after an exhausted aggregate work budget.
func (p *parser) halt(file string, line int) {
	p.halted = true
	p.incomplete(DirectiveConfiguration, file, line, ProblemWorkBudget)
}

func (p *parser) file(name string, data []byte, depth int, inherited Scope) {
	p.cfg.Files = append(p.cfg.Files, name)
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		p.incomplete(DirectiveConfiguration, name, 0, ProblemInvalidEncoding)
		return
	}
	scope := inherited
	for i, raw := range strings.Split(string(data), "\n") {
		if p.halted {
			return
		}
		number := i + 1
		if p.lines++; p.lines > MaxLines || len(raw) > MaxLineBytes {
			p.halt(name, number)
			return
		}
		keyword, args, plain := splitLine(strings.TrimSuffix(raw, "\r"))
		if keyword == "" {
			continue
		}
		if p.directives++; p.directives > MaxDirectives {
			p.halt(name, number)
			return
		}
		d, err := ParseDirective(keyword)
		if err != nil {
			continue
		}
		switch d {
		case DirectiveHost:
			scope = p.block(d, args, inherited)
		case DirectiveMatch:
			scope = p.block(d, args, inherited)
		case DirectiveInclude:
			p.include(args, name, number, depth, scope)
		case DirectiveKexAlgorithms, DirectiveHostKeyAlgorithms:
			p.setting(d, args, plain, name, number, scope)
		}
	}
}

// block classifies a Host or Match line. A block inside a file included from
// a "Match final all" block can only match in the final pass.
func (p *parser) block(d Directive, args []string, inherited Scope) Scope {
	scope := ScopeConditional
	switch d {
	case DirectiveHost:
		if len(args) == 1 && args[0] == string(hostWildcard) {
			scope = ScopeGlobal
		}
	case DirectiveMatch:
		switch {
		case matchIs(args, criterionAll):
			scope = ScopeGlobal
		case matchIs(args, criterionFinal, criterionAll):
			scope = ScopeFinal
		}
	}
	switch {
	case scope == ScopeConditional:
		p.cfg.BlocksIgnored++
	case inherited == ScopeFinal:
		scope = ScopeFinal
	case inherited == ScopeConditional:
		scope = ScopeConditional
	}
	return scope
}

func matchIs(args []string, want ...criterion) bool {
	if len(args) != len(want) {
		return false
	}
	for i, arg := range args {
		if strings.ToLower(arg) != string(want[i]) {
			return false
		}
	}
	return true
}

// include follows an Include line. A conditional context never matches, as
// ssh reads its files with matching disabled, so nothing in them applies and
// they are not opened.
func (p *parser) include(args []string, from string, line, depth int, scope Scope) {
	if scope == ScopeConditional {
		return
	}
	if len(args) == 0 {
		p.unparsed(DirectiveInclude, from, line, ProblemMissingValue)
		return
	}
	var names []string
	for _, arg := range args {
		target, ok := includeTarget(arg)
		if !ok {
			p.incomplete(DirectiveInclude, from, line, ProblemIncludeUnresolved)
			return
		}
		if !strings.ContainsAny(target, "*?") {
			names = append(names, target)
			continue
		}
		matches, err := p.src.Glob(target)
		if err != nil {
			p.includeFailed(err, from, line)
			if p.halted {
				return
			}
		}
		sort.Strings(matches)
		names = append(names, matches...)
	}
	for _, n := range names {
		switch {
		case depth+1 > MaxDepth:
			p.incomplete(DirectiveInclude, from, line, ProblemIncludeDepth)
			return
		case len(p.cfg.Files) >= MaxFiles:
			p.incomplete(DirectiveInclude, from, line, ProblemIncludeLimit)
			return
		}
		data, err := p.src.ReadFile(n, int64(MaxBytes-p.bytes))
		if errors.Is(err, fs.ErrNotExist) {
			// A missing file is skipped, as ssh skips it.
			continue
		}
		if err != nil {
			p.includeFailed(err, from, line)
			if p.halted {
				return
			}
			continue
		}
		if p.bytes += len(data); p.bytes > MaxBytes {
			p.halt(from, line)
			return
		}
		p.file(n, data, depth+1, scope)
		if p.halted {
			return
		}
	}
}

func (p *parser) includeFailed(err error, from string, line int) {
	if errors.Is(err, ErrBudget) {
		p.halt(from, line)
		return
	}
	p.incomplete(DirectiveInclude, from, line, ProblemIncludeUnreadable)
}

// includeTarget resolves one Include argument to an absolute cleaned path.
// Relative names are relative to /etc/ssh in the system file. One pair of
// enclosing double quotes is accepted; every other quote, escape, variable,
// token or home reference, and glob syntax beyond "*" and "?", is not plain.
func includeTarget(arg string) (string, bool) {
	if len(arg) >= 2 && arg[0] == '"' && arg[len(arg)-1] == '"' {
		arg = arg[1 : len(arg)-1]
	}
	if arg == "" || strings.ContainsAny(arg, "\"'`\\$%~[]{}!") {
		return "", false
	}
	for _, c := range arg {
		if c < ' ' || c == 0x7f {
			return "", false
		}
	}
	if !strings.HasPrefix(arg, "/") {
		arg = ConfigDir + "/" + arg
	}
	return path.Clean(arg), true
}

func (p *parser) setting(d Directive, args []string, plain bool, file string, line int, scope Scope) {
	if scope == ScopeConditional {
		p.cfg.SettingsIgnored++
		return
	}
	target := &p.kex
	if d == DirectiveHostKeyAlgorithms {
		target = &p.hka
	}
	switch {
	case !plain:
		target.offer(scope, occurrence{setting: Setting{File: file, Line: line}, unresolved: true})
		return
	case len(args) == 0:
		p.unparsed(d, file, line, ProblemMissingValue)
		return
	case len(args) > 1:
		p.unparsed(d, file, line, ProblemExtraArgs)
		return
	case !sshdconfig.ValidAlgorithmList(args[0]):
		p.unparsed(d, file, line, ProblemBadValue)
		return
	}
	target.offer(scope, occurrence{setting: Setting{Value: args[0], File: file, Line: line}})
}

// splitLine splits one configuration line: the keyword ends at whitespace or
// "=", one "=" may separate it from the arguments, arguments are separated
// by blanks and an argument starting with "#" ends the line. plain is false
// when an argument holds a quote, an escape, a variable or token marker, a
// home reference or a control character: such a line is not interpreted.
func splitLine(line string) (keyword string, args []string, plain bool) {
	s := strings.TrimLeft(line, " \t")
	if s == "" || s[0] == '#' {
		return "", nil, true
	}
	end := strings.IndexAny(s, " \t=")
	if end < 0 {
		return s, nil, true
	}
	keyword = s[:end]
	rest := strings.TrimLeft(s[end:], " \t")
	if strings.HasPrefix(rest, "=") {
		rest = strings.TrimLeft(rest[1:], " \t")
	}
	plain = true
	for _, field := range strings.FieldsFunc(rest, func(r rune) bool { return r == ' ' || r == '\t' }) {
		if field[0] == '#' {
			break
		}
		if strings.ContainsAny(field, "\"'`\\$%~") || strings.ContainsFunc(field, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			plain = false
		}
		args = append(args, field)
	}
	return keyword, args, plain
}

// Observation is what the sshconfig.config check grades.
type Observation struct {
	ExplicitDirectives []Directive
	ListsFromDefaults  []Directive
	DefaultsVersion    sshdconfig.Version
	DetectedVersion    sshdconfig.Version
	VersionDetected    bool
	Selection          sshdconfig.Selection
	Unparsed           []Unparsed
	Unresolved         []Unparsed
	UnparsedOmitted    int
	BlocksIgnored      int
	SettingsIgnored    int
}

// Record notes how one list was derived: from an explicit value, from the
// defaults, or from both when a modifier was applied.
func (o *Observation) Record(d Directive, explicit, fromDefaults bool) {
	if explicit {
		o.ExplicitDirectives = append(o.ExplicitDirectives, d)
	}
	if fromDefaults {
		o.ListsFromDefaults = append(o.ListsFromDefaults, d)
	}
}
