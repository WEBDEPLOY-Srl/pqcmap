// SPDX-License-Identifier: Apache-2.0

package sshclientconfig

import (
	"errors"
	"fmt"
	"strings"
)

// Directive is the closed set of ssh_config keywords the audit interprets.
// Values are the lower-case keyword; ssh matches keywords case-insensitively.
type Directive string

const (
	DirectiveInclude           Directive = "include"
	DirectiveHost              Directive = "host"
	DirectiveMatch             Directive = "match"
	DirectiveKexAlgorithms     Directive = "kexalgorithms"
	DirectiveHostKeyAlgorithms Directive = "hostkeyalgorithms"
	// DirectiveConfiguration names a problem with the input as a whole (an
	// exhausted work budget, an unreadable encoding) rather than one keyword.
	DirectiveConfiguration Directive = "configuration"
)

var directives = []Directive{DirectiveInclude, DirectiveHost, DirectiveMatch, DirectiveKexAlgorithms, DirectiveHostKeyAlgorithms, DirectiveConfiguration}

// ErrUninterpreted marks a keyword the audit does not interpret.
var ErrUninterpreted = errors.New("keyword not interpreted")

// ParseDirective maps a keyword, in any case, to a Directive. The
// whole-input pseudo directive is not a keyword and is never returned.
func ParseDirective(raw string) (Directive, error) {
	lower := strings.ToLower(raw)
	for _, d := range directives {
		if d != DirectiveConfiguration && lower == string(d) {
			return d, nil
		}
	}
	return "", fmt.Errorf("%w: %q", ErrUninterpreted, raw)
}

func (d *Directive) UnmarshalText(text []byte) error {
	parsed, err := ParseDirective(string(text))
	if err == nil {
		*d = parsed
	}
	return err
}

// Name is the keyword as the ssh_config manual spells it.
func (d Directive) Name() string {
	switch d {
	case DirectiveInclude:
		return "Include"
	case DirectiveHost:
		return "Host"
	case DirectiveMatch:
		return "Match"
	case DirectiveKexAlgorithms:
		return "KexAlgorithms"
	case DirectiveHostKeyAlgorithms:
		return "HostKeyAlgorithms"
	case DirectiveConfiguration:
		return "Configuration"
	}
	return ""
}

// Problem is why a directive was not interpreted.
type Problem string

const (
	ProblemMissingValue      Problem = "missing_value"
	ProblemExtraArgs         Problem = "extra_arguments"
	ProblemBadValue          Problem = "invalid_value"
	ProblemUnresolvedValue   Problem = "value_not_plain"
	ProblemIncludeDepth      Problem = "include_depth_exceeded"
	ProblemIncludeLimit      Problem = "include_file_limit"
	ProblemIncludeUnreadable Problem = "include_unreadable"
	ProblemIncludeUnresolved Problem = "include_not_plain"
	ProblemWorkBudget        Problem = "work_budget_exceeded"
	ProblemInvalidEncoding   Problem = "invalid_encoding"
)

var problems = []Problem{
	ProblemMissingValue, ProblemExtraArgs, ProblemBadValue, ProblemUnresolvedValue, ProblemIncludeDepth,
	ProblemIncludeLimit, ProblemIncludeUnreadable, ProblemIncludeUnresolved, ProblemWorkBudget, ProblemInvalidEncoding,
}

// ParseProblem validates a problem name.
func ParseProblem(raw string) (Problem, error) {
	for _, p := range problems {
		if raw == string(p) {
			return p, nil
		}
	}
	return "", fmt.Errorf("unknown problem %q", raw)
}

func (p *Problem) UnmarshalText(text []byte) error {
	parsed, err := ParseProblem(string(text))
	if err == nil {
		*p = parsed
	}
	return err
}

// Scope says which connections a setting applies to.
type Scope string

const (
	// ScopeGlobal is configuration outside any block, or inside "Host *" or
	// "Match all": it applies to every connection in the first pass.
	ScopeGlobal Scope = "global"
	// ScopeFinal is a "Match final all" block: it applies to every
	// connection, in the final pass, after every global value.
	ScopeFinal Scope = "final"
	// ScopeConditional is any other Host or Match block: it applies only to
	// some connections and is not graded.
	ScopeConditional Scope = "conditional"
)

var scopes = []Scope{ScopeGlobal, ScopeFinal, ScopeConditional}

// ParseScope validates a scope name.
func ParseScope(raw string) (Scope, error) {
	for _, s := range scopes {
		if raw == string(s) {
			return s, nil
		}
	}
	return "", fmt.Errorf("unknown scope %q", raw)
}

func (s *Scope) UnmarshalText(text []byte) error {
	parsed, err := ParseScope(string(text))
	if err == nil {
		*s = parsed
	}
	return err
}

// criterion is a Match criterion the audit recognises; every other criterion
// makes the block conditional.
type criterion string

const (
	criterionAll   criterion = "all"
	criterionFinal criterion = "final"
)

// hostWildcard is the single Host pattern that matches every host.
const hostWildcard = '*'
