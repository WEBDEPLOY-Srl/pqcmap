// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"fmt"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
)

type CommandName string
type FlagName string
type ProgramName string

const ProgramPQGrade ProgramName = "pqgrade"

func ParseProgramName(raw string) (ProgramName, error) {
	value := ProgramName(raw)
	if value == ProgramPQGrade {
		return value, nil
	}
	return "", fmt.Errorf("unknown program name %q", raw)
}
func (name *ProgramName) UnmarshalText(data []byte) error {
	parsed, err := ParseProgramName(string(data))
	if err == nil {
		*name = parsed
	}
	return err
}

const (
	CommandScan    CommandName = "scan"
	CommandCatalog CommandName = "catalog"
	CommandExplain CommandName = "explain"
	CommandVersion CommandName = "version"
	CommandHelp    CommandName = "help"
)

func ParseFlagName(raw string) (FlagName, error) {
	value := FlagName(raw)
	switch value {
	case FlagHelpShort, FlagHelpLong, FlagProfile, FlagFormat, FlagOut, FlagSNI, FlagTimeout, FlagMinInterval, FlagConcurrency, FlagMaxTargets, FlagFailOn, FlagJSON,
		FlagTLSName, FlagSniffAll, FlagSkipPort, FlagSniffTimeout, FlagMaxNames, FlagAllowRoot, FlagFromNmap:
		return value, nil
	default:
		return "", fmt.Errorf("unknown flag name %q", raw)
	}
}
func (name *FlagName) UnmarshalText(data []byte) error {
	parsed, err := ParseFlagName(string(data))
	if err == nil {
		*name = parsed
	}
	return err
}

const (
	FlagHelpShort   FlagName = "-h"
	FlagHelpLong    FlagName = "--help"
	FlagProfile     FlagName = "profile"
	FlagFormat      FlagName = "format"
	FlagOut         FlagName = "out"
	FlagSNI         FlagName = "sni"
	FlagTimeout     FlagName = "timeout"
	FlagMinInterval FlagName = "min-interval"
	FlagConcurrency FlagName = "concurrency"
	FlagMaxTargets  FlagName = "max-targets"
	FlagFailOn      FlagName = "fail-on"
	FlagJSON        FlagName = "json"
)

// Discovery flags (discover and check).
const (
	FlagTLSName      FlagName = "name"
	FlagSniffAll     FlagName = "sniff-all"
	FlagSkipPort     FlagName = "skip-port"
	FlagSniffTimeout FlagName = "sniff-timeout"
	FlagMaxNames     FlagName = "max-names"
	FlagAllowRoot    FlagName = "allow-root"
	FlagFromNmap     FlagName = "from-nmap"
)

func ParseCommandName(raw string) (CommandName, error) {
	name := CommandName(raw)
	if _, ok := commands[name]; ok {
		return name, nil
	}
	return "", fmt.Errorf("unknown command %q", raw)
}
func (name *CommandName) UnmarshalText(data []byte) error {
	parsed, err := ParseCommandName(string(data))
	if err == nil {
		*name = parsed
	}
	return err
}

type OutputFormat string

const (
	FormatAuto       OutputFormat = ""
	FormatText       OutputFormat = "text"
	FormatJSON       OutputFormat = "json"
	FormatMarkdown   OutputFormat = "markdown"
	FormatPrometheus OutputFormat = "prom"
)

func ParseOutputFormat(raw string) (OutputFormat, error) {
	format := OutputFormat(raw)
	switch format {
	case FormatAuto, FormatText, FormatJSON, FormatMarkdown, FormatPrometheus:
		return format, nil
	default:
		return FormatAuto, fmt.Errorf("unknown output format %q", raw)
	}
}
func (format *OutputFormat) UnmarshalText(data []byte) error {
	parsed, err := ParseOutputFormat(string(data))
	if err == nil {
		*format = parsed
	}
	return err
}

func ParseTargetScheme(raw string) (catalog.Scheme, error) {
	scheme, err := catalog.ParseScheme(raw)
	if err == nil {
		if _, ok := scanners[scheme]; ok {
			return scheme, nil
		}
		return "", fmt.Errorf("unknown target scheme %q", raw)
	}
	candidate := catalog.Scheme(raw)
	if _, ok := scanners[candidate]; ok {
		return candidate, nil
	}
	return "", fmt.Errorf("unknown target scheme %q", raw)
}
