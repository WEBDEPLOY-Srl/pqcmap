// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type CommandName string
type FlagName string
type ProgramName string
type addressKind string

const (
	addressHostPort addressKind = "hostPort"
	addressNameOnly addressKind = "nameOnly"
)

func parseAddressKind(raw string) (addressKind, error) {
	value := addressKind(raw)
	switch value {
	case addressHostPort, addressNameOnly:
		return value, nil
	default:
		return "", fmt.Errorf("unknown address kind %q", raw)
	}
}

func (kind *addressKind) UnmarshalText(data []byte) error {
	parsed, err := parseAddressKind(string(data))
	if err == nil {
		*kind = parsed
	}
	return err
}

const ProgramPQCMap ProgramName = "pqcmap"

func ParseProgramName(raw string) (ProgramName, error) {
	value := ProgramName(raw)
	if value == ProgramPQCMap {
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
	CommandRender  CommandName = "render"
)

func ParseFlagName(raw string) (FlagName, error) {
	value := FlagName(raw)
	switch value {
	case FlagHelpShort, FlagHelpLong, FlagProfile, FlagFormat, FlagOut, FlagSNI, FlagTimeout, FlagMinInterval, FlagConcurrency, FlagMaxTargets, FlagFailOn, FlagJSON, FlagTargets,
		FlagTLSName, FlagSniffAll, FlagSkipPort, FlagSniffTimeout, FlagMaxNames, FlagAllowRoot, FlagFromNmap, FlagSSHDT, FlagResolver, FlagDKIMSelector:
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
	FlagHelpShort    FlagName = "-h"
	FlagHelpLong     FlagName = "--help"
	FlagProfile      FlagName = "profile"
	FlagFormat       FlagName = "format"
	FlagOut          FlagName = "out"
	FlagSNI          FlagName = "sni"
	FlagTimeout      FlagName = "timeout"
	FlagMinInterval  FlagName = "min-interval"
	FlagConcurrency  FlagName = "concurrency"
	FlagMaxTargets   FlagName = "max-targets"
	FlagFailOn       FlagName = "fail-on"
	FlagJSON         FlagName = "json"
	FlagTargets      FlagName = "targets"
	FlagResolver     FlagName = "resolver"
	FlagDKIMSelector FlagName = "dkim-selector"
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

type OutputFormat = report.Format

const (
	FormatAuto       OutputFormat = ""
	FormatText                    = report.FormatText
	FormatJSON                    = report.FormatJSON
	FormatMarkdown                = report.FormatMarkdown
	FormatPrometheus              = report.FormatPrometheus
	FormatCBOM                    = report.FormatCBOM
)

func ParseOutputFormat(raw string) (OutputFormat, error) {
	if raw == string(FormatAuto) {
		return FormatAuto, nil
	}
	return report.ParseFormat(raw)
}
func ParseTargetScheme(raw string) (catalog.Scheme, error) {
	return parseTargetScheme(raw, scanners)
}

func parseTargetScheme(raw string, registry map[catalog.Scheme]scannerEntry) (catalog.Scheme, error) {
	scheme, err := catalog.ParseScheme(raw)
	if err == nil {
		if _, ok := registry[scheme]; ok {
			return scheme, nil
		}
		return "", fmt.Errorf("unknown target scheme %q", raw)
	}
	candidate := catalog.Scheme(raw)
	if _, ok := registry[candidate]; ok {
		return candidate, nil
	}
	return "", fmt.Errorf("unknown target scheme %q", raw)
}
