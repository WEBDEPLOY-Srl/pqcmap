// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type storedReportField string

// CatalogIdentifierPattern is the report-v1 format for open catalog identifiers.
const CatalogIdentifierPattern = `^[a-z][a-z0-9-]{1,39}$`

var catalogIdentifierPattern = regexp.MustCompile(CatalogIdentifierPattern)
var checkReasonIdentifierPattern = regexp.MustCompile(`^[a-z][a-z0-9._-]*$`)

var ErrInvalidStoredReport = errors.New("invalid stored report")

type storedReportError struct{ cause error }

func (err storedReportError) Error() string        { return err.cause.Error() }
func (err storedReportError) Unwrap() error        { return err.cause }
func (err storedReportError) Is(target error) bool { return target == ErrInvalidStoredReport }

type reportPathSegment struct {
	field   storedReportField
	indexed bool
}

const (
	storedFieldSchemaVersion         storedReportField = "schemaVersion"
	storedFieldScanner               storedReportField = "scanner"
	storedFieldName                  storedReportField = "name"
	storedFieldVersion               storedReportField = "version"
	storedFieldCommit                storedReportField = "commit"
	storedFieldCatalogVersion        storedReportField = "catalogVersion"
	storedFieldProfile               storedReportField = "profile"
	storedFieldGeneratedAt           storedReportField = "generatedAt"
	storedFieldMode                  storedReportField = "mode"
	storedFieldPrivilege             storedReportField = "privilege"
	storedFieldTargets               storedReportField = "targets"
	storedFieldSummary               storedReportField = "summary"
	storedFieldPass                  storedReportField = "pass"
	storedFieldWarn                  storedReportField = "warn"
	storedFieldFail                  storedReportField = "fail"
	storedFieldError                 storedReportField = "error"
	storedFieldID                    storedReportField = "id"
	storedFieldTool                  storedReportField = "tool"
	storedFieldAddress               storedReportField = "address"
	storedFieldHost                  storedReportField = "host"
	storedFieldSource                storedReportField = "source"
	storedFieldVerdict               storedReportField = "verdict"
	storedFieldFindings              storedReportField = "findings"
	storedFieldObservations          storedReportField = "observations"
	storedFieldDurationMS            storedReportField = "durationMs"
	storedFieldCheck                 storedReportField = "check"
	storedFieldReason                storedReportField = "reason"
	storedFieldOutcome               storedReportField = "outcome"
	storedFieldAnchor                storedReportField = "anchor"
	storedFieldTitle                 storedReportField = "title"
	storedFieldObserved              storedReportField = "observed"
	storedFieldDocURL                storedReportField = "docUrl"
	storedFieldErrors                storedReportField = "errors"
	storedFieldStage                 storedReportField = "stage"
	storedFieldCode                  storedReportField = "code"
	storedFieldMessage               storedReportField = "message"
	storedFieldTLS                   storedReportField = "tls"
	storedFieldSSH                   storedReportField = "ssh"
	storedFieldSTARTTLS              storedReportField = "starttls"
	storedFieldGreeting              storedReportField = "greeting"
	storedFieldEHLOExtensions        storedReportField = "ehloExtensions"
	storedFieldCapabilities          storedReportField = "capabilities"
	storedFieldSTARTTLSOffered       storedReportField = "starttlsOffered"
	storedFieldLocal                 storedReportField = "local"
	storedFieldUnchecked             storedReportField = "unchecked"
	storedFieldKind                  storedReportField = "kind"
	storedFieldSubject               storedReportField = "subject"
	storedFieldDetail                storedReportField = "detail"
	storedFieldInventory             storedReportField = "inventory"
	storedFieldHostname              storedReportField = "hostname"
	storedFieldPlatform              storedReportField = "platform"
	storedFieldNames                 storedReportField = "names"
	storedFieldCount                 storedReportField = "count"
	storedFieldSources               storedReportField = "sources"
	storedFieldSockets               storedReportField = "sockets"
	storedFieldProto                 storedReportField = "proto"
	storedFieldBind                  storedReportField = "bind"
	storedFieldPort                  storedReportField = "port"
	storedFieldScope                 storedReportField = "scope"
	storedFieldUID                   storedReportField = "uid"
	storedFieldProcess               storedReportField = "process"
	storedFieldNetNS                 storedReportField = "netns"
	storedFieldIdentified            storedReportField = "identified"
	storedFieldHint                  storedReportField = "hint"
	storedFieldBannerPrefix          storedReportField = "bannerPrefix"
	storedFieldFiles                 storedReportField = "files"
	storedFieldPath                  storedReportField = "path"
	storedFieldReadable              storedReportField = "readable"
	storedFieldResolved              storedReportField = "resolved"
	storedFieldSoftware              storedReportField = "software"
	storedFieldPackage               storedReportField = "package"
	storedFieldCoverage              storedReportField = "coverage"
	storedFieldSourcesExamined       storedReportField = "sourcesExamined"
	storedFieldSourcesSkipped        storedReportField = "sourcesSkipped"
	storedFieldProtocolsSupported    storedReportField = "protocolsSupported"
	storedFieldProtocolsNotSupported storedReportField = "protocolsNotSupported"
	storedFieldNotes                 storedReportField = "notes"
	storedFieldProtocol              storedReportField = "protocol"
	storedFieldPorts                 storedReportField = "ports"
	storedFieldTransport             storedReportField = "transport"
)

const (
	renderMaxFindingTitle        = 256
	renderMaxErrorMessage        = 256
	renderMaxStartTLSGreeting    = 1024
	renderMaxStartTLSCapItems    = 64
	renderMaxCapabilityLength    = 128
	renderMaxUncheckedItems      = 501
	renderMaxUncheckedSubject    = 128
	renderMaxUncheckedDetail     = 256
	renderMaxHostname            = 253
	renderMaxPlatform            = 128
	renderMaxSockets             = 500
	renderMaxSocketBind          = 128
	renderMaxSocketNetNS         = 128
	renderMaxSocketProcess       = 128
	renderMaxSocketHint          = 128
	renderMaxSocketBanner        = 64
	renderMaxSocketTargets       = 20
	renderMaxSocketTargetLength  = 256
	renderMaxFiles               = 500
	renderMaxFilePath            = 4096
	renderMaxFileTool            = 128
	renderMaxFileResolved        = 4096
	renderMaxSoftware            = 100
	renderMaxSoftwareText        = 128
	renderMaxCoverageSources     = 64
	renderMaxCoverageSkipped     = 64
	renderMaxCoverageSupported   = 32
	renderMaxCoverageUnsupported = 32
	renderMaxCoveragePorts       = 4
	renderMaxCoverageNotes       = 8
	renderMaxCoverageNoteLength  = 200
	renderMaxReportPort          = 65535
)

type ReportRenderBound struct {
	JSONPointer string
	Value       int
}

// StoredReportRenderBounds returns report-v1 limits enforced by render.
func StoredReportRenderBounds() []ReportRenderBound {
	return []ReportRenderBound{
		{"/properties/unchecked/maxItems", renderMaxUncheckedItems},
		{"/$defs/finding/properties/title/maxLength", renderMaxFindingTitle},
		{"/$defs/error/properties/message/maxLength", renderMaxErrorMessage},
		{"/$defs/target/properties/observations/properties/starttls/anyOf/1/properties/greeting/maxLength", renderMaxStartTLSGreeting},
		{"/$defs/target/properties/observations/properties/starttls/anyOf/1/properties/ehloExtensions/maxItems", renderMaxStartTLSCapItems},
		{"/$defs/target/properties/observations/properties/starttls/anyOf/1/properties/ehloExtensions/items/maxLength", renderMaxCapabilityLength},
		{"/$defs/target/properties/observations/properties/starttls/anyOf/1/properties/capabilities/maxItems", renderMaxStartTLSCapItems},
		{"/$defs/target/properties/observations/properties/starttls/anyOf/1/properties/capabilities/items/maxLength", renderMaxCapabilityLength},
		{"/$defs/coverage/properties/sourcesExamined/maxItems", renderMaxCoverageSources},
		{"/$defs/coverage/properties/sourcesSkipped/maxItems", renderMaxCoverageSkipped},
		{"/$defs/coverage/properties/protocolsSupported/maxItems", renderMaxCoverageSupported},
		{"/$defs/coverage/properties/protocolsNotSupported/maxItems", renderMaxCoverageUnsupported},
		{"/$defs/coverage/properties/protocolsNotSupported/items/properties/ports/maxItems", renderMaxCoveragePorts},
		{"/$defs/coverage/properties/protocolsNotSupported/items/properties/ports/items/maximum", renderMaxReportPort},
		{"/$defs/coverage/properties/notes/maxItems", renderMaxCoverageNotes},
		{"/$defs/coverage/properties/notes/items/maxLength", renderMaxCoverageNoteLength},
		{"/$defs/unchecked/properties/subject/maxLength", renderMaxUncheckedSubject},
		{"/$defs/unchecked/properties/detail/maxLength", renderMaxUncheckedDetail},
		{"/$defs/inventory/properties/hostname/maxLength", renderMaxHostname},
		{"/$defs/inventory/properties/platform/maxLength", renderMaxPlatform},
		{"/$defs/inventory/properties/sockets/maxItems", renderMaxSockets},
		{"/$defs/inventory/properties/sockets/items/properties/bind/maxLength", renderMaxSocketBind},
		{"/$defs/inventory/properties/sockets/items/properties/process/maxLength", renderMaxSocketProcess},
		{"/$defs/inventory/properties/sockets/items/properties/netns/maxLength", renderMaxSocketNetNS},
		{"/$defs/inventory/properties/sockets/items/properties/hint/maxLength", renderMaxSocketHint},
		{"/$defs/inventory/properties/sockets/items/properties/bannerPrefix/maxLength", renderMaxSocketBanner},
		{"/$defs/inventory/properties/sockets/items/properties/targets/maxItems", renderMaxSocketTargets},
		{"/$defs/inventory/properties/sockets/items/properties/targets/items/maxLength", renderMaxSocketTargetLength},
		{"/$defs/inventory/properties/sockets/items/properties/port/maximum", renderMaxReportPort},
		{"/$defs/inventory/properties/files/maxItems", renderMaxFiles},
		{"/$defs/inventory/properties/files/items/properties/path/maxLength", renderMaxFilePath},
		{"/$defs/inventory/properties/files/items/properties/tool/maxLength", renderMaxFileTool},
		{"/$defs/inventory/properties/files/items/properties/resolved/maxLength", renderMaxFileResolved},
		{"/$defs/inventory/properties/software/maxItems", renderMaxSoftware},
		{"/$defs/inventory/properties/software/items/properties/package/maxLength", renderMaxSoftwareText},
		{"/$defs/inventory/properties/software/items/properties/version/maxLength", renderMaxSoftwareText},
		{"/$defs/inventory/properties/software/items/properties/hint/maxLength", renderMaxSoftwareText},
	}
}

func init() { register(CommandRender, "render a stored report", render, renderUsage) }

func renderUsage(prog string, w io.Writer) {
	fmt.Fprintf(w, "usage: %s %s --format %s FILE.json\n", prog, CommandRender, strings.Join(formatStrings(report.RenderFormats()), "|"))
}

func render(prog string, args []string, stdout, stderr io.Writer) int {
	fs := flagSet(string(CommandRender), fmt.Sprintf("usage: %s %s --format %s FILE.json", prog, CommandRender, strings.Join(formatStrings(report.RenderFormats()), "|")))
	formatRaw := fs.String(string(FlagFormat), string(FormatText), "output format: "+formatHelp(report.RenderFormats()))
	if err := parseFlags(fs, args, stdout, stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	format, err := report.ParseFormat(*formatRaw)
	if err != nil || !formatIn(format, report.RenderFormats()) || fs.NArg() != 1 {
		fmt.Fprintln(stderr, "invalid render options or missing report file")
		return 2
	}
	data, err := readStoredReport(fs.Arg(0))
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	stored, err := decodeStoredReport(data)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	switch format {
	case report.FormatText:
		err = stored.Text(stdout)
	case report.FormatMarkdown:
		err = stored.Markdown(stdout)
	case report.FormatPrometheus:
		err = stored.Prom(stdout)
	case report.FormatCBOM:
		err = stored.CBOM(stdout)
	}
	if err != nil {
		fmt.Fprintf(stderr, "write report: %v\n", err)
		return 4
	}
	return 0
}

func formatHelp(formats []report.Format) string { return strings.Join(formatStrings(formats), ", ") }
func formatStrings(formats []report.Format) []string {
	names := make([]string, len(formats))
	for i, format := range formats {
		names[i] = string(format)
	}
	return names
}
func formatIn(value report.Format, formats []report.Format) bool {
	for _, format := range formats {
		if value == format {
			return true
		}
	}
	return false
}

func readStoredReport(path string) ([]byte, error) {
	var data []byte
	var err error
	if path == operatorStdinPath {
		data, err = readOperatorBytes(stdin, storedReportMaxBytes)
	} else {
		var input io.ReadCloser
		input, err = openOperatorFile(path, storedReportMaxBytes)
		if err == nil {
			data, err = io.ReadAll(input)
			closeErr := input.Close()
			if err == nil {
				err = closeErr
			}
		}
	}
	if errors.Is(err, ErrInputTooLarge) {
		return nil, errors.New("report larger than 32 MiB")
	}
	if err != nil {
		return nil, fmt.Errorf("read report: %w", err)
	}
	return data, nil
}

func decodeStoredReport(data []byte) (report.Report, error) {
	stored, err := decodeStoredReportData(data)
	if err != nil {
		return report.Report{}, storedReportError{cause: err}
	}
	return stored, nil
}

func decodeStoredReportData(data []byte) (report.Report, error) {
	var header map[string]json.RawMessage
	if err := json.Unmarshal(data, &header); err == nil {
		if raw, ok := header[string(storedFieldSchemaVersion)]; ok {
			var schemaVersion string
			if json.Unmarshal(raw, &schemaVersion) == nil {
				if _, err := report.ParseReportSchemaVersion(schemaVersion); err != nil {
					return report.Report{}, fmt.Errorf("unknown schemaVersion %q", schemaVersion)
				}
			}
		}
	}
	if err := explainNewerCatalogIdentifiers(data); err != nil {
		return report.Report{}, err
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var stored report.Report
	if err := decoder.Decode(&stored); err != nil {
		return report.Report{}, fmt.Errorf("invalid JSON report: %w", err)
	}
	if _, err := report.ParseReportSchemaVersion(string(stored.SchemaVersion)); err != nil {
		return report.Report{}, fmt.Errorf("unknown schemaVersion %q", stored.SchemaVersion)
	}
	if _, err := catalog.ParseProfile(string(stored.Profile)); err != nil {
		return report.Report{}, fmt.Errorf("invalid report profile: %w", err)
	}
	if _, err := report.ParseScannerName(string(stored.Scanner.Name)); err != nil {
		return report.Report{}, fmt.Errorf("invalid scanner name: %w", err)
	}
	if stored.GeneratedAt.IsZero() {
		return report.Report{}, errors.New("invalid report: generatedAt is required")
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); err != io.EOF {
		return report.Report{}, errors.New("invalid JSON report: trailing value or malformed data")
	}
	if err := validateStoredReport(data, stored); err != nil {
		return report.Report{}, err
	}
	return stored, nil
}

func explainNewerCatalogIdentifiers(data []byte) error {
	var document any
	if err := json.Unmarshal(data, &document); err != nil {
		return nil
	}
	var walk func(any, string) error
	walk = func(value any, path string) error {
		if identifier, ok := value.(string); ok {
			field, parse := openCatalogIdentifierParser(path)
			if parse != nil {
				format := catalogIdentifierPattern
				if field == "finding.check" || field == "finding.reason" {
					format = checkReasonIdentifierPattern
				}
				if err := parse(identifier); err != nil && format.MatchString(identifier) {
					return fmt.Errorf("report uses %s %q from a newer catalog; upgrade pqcmap to render it", field, identifier)
				}
			}
			return nil
		}
		switch node := value.(type) {
		case map[string]any:
			keys := make([]string, 0, len(node))
			for key := range node {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				child := node[key]
				childPath := key
				if path != "" {
					childPath = path + "." + key
				}
				if err := walk(child, childPath); err != nil {
					return err
				}
			}
		case []any:
			for index, child := range node {
				if err := walk(child, fmt.Sprintf("%s[%d]", path, index)); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(document, "")
}

func openCatalogIdentifierParser(path string) (string, func(string) error) {
	switch {
	case indexedReportPath(path, []reportPathSegment{{storedFieldTargets, true}, {storedFieldTool, false}}):
		return string(storedFieldTool), func(value string) error { _, err := catalog.ParseToolID(value); return err }
	case indexedReportPath(path, []reportPathSegment{{storedFieldCoverage, false}, {storedFieldSourcesExamined, true}}):
		return "coverage source", func(value string) error { _, err := catalog.ParseCoverageSource(value); return err }
	case indexedReportPath(path, []reportPathSegment{{storedFieldCoverage, false}, {storedFieldSourcesSkipped, true}, {storedFieldSource, false}}):
		return "coverage source", func(value string) error { _, err := catalog.ParseCoverageSource(value); return err }
	case indexedReportPath(path, []reportPathSegment{{storedFieldCoverage, false}, {storedFieldProtocolsSupported, true}}):
		return "supported protocol", func(value string) error { _, err := catalog.ParseSupportedProtocol(value); return err }
	case indexedReportPath(path, []reportPathSegment{{storedFieldCoverage, false}, {storedFieldProtocolsNotSupported, true}, {storedFieldProtocol, false}}):
		return "coverage protocol", func(value string) error { _, err := catalog.ParseCoverageProtocol(value); return err }
	case indexedReportPath(path, []reportPathSegment{{storedFieldInventory, false}, {storedFieldSockets, true}, {storedFieldIdentified, false}}):
		return "socket identification", func(value string) error { _, err := report.ParseSocketIdentified(value); return err }
	case indexedReportPath(path, []reportPathSegment{{storedFieldInventory, false}, {storedFieldNames, false}, {storedFieldSources, true}}):
		return "name source", func(value string) error { _, err := report.ParseNameSource(value); return err }
	case indexedReportPath(path, []reportPathSegment{{storedFieldInventory, false}, {storedFieldSoftware, true}, {storedFieldSource, false}}):
		return "software source", func(value string) error { _, err := report.ParseSoftwareSource(value); return err }
	case indexedReportPath(path, []reportPathSegment{{storedFieldTargets, true}, {storedFieldFindings, true}, {storedFieldCheck, false}}):
		return "finding.check", func(value string) error { _, err := catalog.ParseCheckID(value); return err }
	case indexedReportPath(path, []reportPathSegment{{storedFieldTargets, true}, {storedFieldFindings, true}, {storedFieldReason, false}}):
		return "finding.reason", func(value string) error { _, err := catalog.ParseReason(value); return err }
	default:
		return "", nil
	}
}

func indexedReportPath(path string, segments []reportPathSegment) bool {
	position := 0
	for index, segment := range segments {
		if index > 0 {
			if position >= len(path) || path[position] != '.' {
				return false
			}
			position++
		}
		field := string(segment.field)
		if !strings.HasPrefix(path[position:], field) {
			return false
		}
		position += len(field)
		if segment.indexed {
			if position >= len(path) || path[position] != '[' {
				return false
			}
			position++
			digitStart := position
			for position < len(path) && path[position] >= '0' && path[position] <= '9' {
				position++
			}
			if position == digitStart || position >= len(path) || path[position] != ']' {
				return false
			}
			position++
		}
	}
	return position == len(path)
}

func validateStoredReport(data []byte, stored report.Report) error {
	root, err := decodeJSONObject(data, "report")
	if err != nil {
		return err
	}
	if err := requireJSONFields(root, "report", storedFieldSchemaVersion, storedFieldScanner, storedFieldProfile, storedFieldGeneratedAt, storedFieldTargets, storedFieldSummary); err != nil {
		return err
	}
	for _, key := range []storedReportField{storedFieldMode, storedFieldPrivilege} {
		if raw, ok := root[key]; ok {
			value, err := readJSONString(raw, "report."+string(key))
			if err != nil {
				return err
			}
			if key == storedFieldMode {
				if _, err := report.ParseMode(value); err != nil {
					return fmt.Errorf("invalid report mode: %w", err)
				}
			} else if _, err := report.ParsePrivilege(value); err != nil {
				return fmt.Errorf("invalid report privilege: %w", err)
			}
		}
	}
	scanner, err := decodeJSONObject(root[storedFieldScanner], string(storedFieldScanner))
	if err != nil {
		return err
	}
	if err := requireJSONFields(scanner, string(storedFieldScanner), storedFieldName, storedFieldVersion, storedFieldCommit, storedFieldCatalogVersion); err != nil {
		return err
	}
	for _, key := range []storedReportField{storedFieldName, storedFieldVersion, storedFieldCommit, storedFieldCatalogVersion} {
		if err := validateStringType(scanner[key], "scanner."+string(key)); err != nil {
			return err
		}
	}
	summary, err := decodeJSONObject(root[storedFieldSummary], string(storedFieldSummary))
	if err != nil {
		return err
	}
	if err := requireJSONFields(summary, string(storedFieldSummary), storedFieldTargets, storedFieldPass, storedFieldWarn, storedFieldFail, storedFieldError); err != nil {
		return err
	}
	for _, key := range []storedReportField{storedFieldTargets, storedFieldPass, storedFieldWarn, storedFieldFail, storedFieldError} {
		value, err := jsonInt(summary[key], "summary."+string(key))
		if err != nil || value < 0 {
			return fmt.Errorf("invalid report: summary.%s must be a non-negative integer", key)
		}
	}
	if stored.Targets == nil {
		return errors.New("invalid report: targets must be an array")
	}
	targets, err := decodeJSONArray(root[storedFieldTargets], string(storedFieldTargets))
	if err != nil {
		return err
	}
	for i, raw := range targets {
		if err := validateStoredTarget(raw, i); err != nil {
			return err
		}
	}
	if raw, ok := root[storedFieldUnchecked]; ok {
		if err := validateUncheckedArray(raw); err != nil {
			return err
		}
	}
	if raw, ok := root[storedFieldInventory]; ok {
		if string(raw) == "null" {
			return errors.New("invalid report: inventory must be an object")
		}
		if err := validateInventory(raw); err != nil {
			return err
		}
	}
	if raw, ok := root[storedFieldCoverage]; ok {
		if string(raw) == "null" {
			return errors.New("invalid report: coverage must be an object")
		}
		if err := validateCoverage(raw); err != nil {
			return err
		}
	}
	return nil
}

func validateStoredTarget(raw json.RawMessage, index int) error {
	path := fmt.Sprintf("targets[%d]", index)
	target, err := decodeJSONObject(raw, path)
	if err != nil {
		return err
	}
	if err := requireJSONFields(target, path, storedFieldID, storedFieldTool, storedFieldAddress, storedFieldName, storedFieldHost, storedFieldVerdict, storedFieldFindings, storedFieldObservations, storedFieldErrors, storedFieldDurationMS); err != nil {
		return err
	}
	for _, key := range []storedReportField{storedFieldID, storedFieldAddress, storedFieldName} {
		if err := validateStringType(target[key], path+"."+string(key)); err != nil {
			return err
		}
	}
	tool, err := readJSONString(target[storedFieldTool], path+"."+string(storedFieldTool))
	if err != nil {
		return err
	}
	if _, err := catalog.ParseToolID(tool); err != nil {
		return fmt.Errorf("invalid report tool: %w", err)
	}
	verdict, err := readJSONString(target[storedFieldVerdict], path+"."+string(storedFieldVerdict))
	if err != nil {
		return err
	}
	if _, err := catalog.ParseOutcome(verdict); err != nil {
		return fmt.Errorf("invalid report verdict: %w", err)
	}
	if source, ok := target[storedFieldSource]; ok {
		value, err := readJSONString(source, path+"."+string(storedFieldSource))
		if err != nil {
			return err
		}
		if _, err := report.ParseTargetSource(value); err != nil {
			return fmt.Errorf("invalid report target source: %w", err)
		}
	}
	if !bytes.Equal(bytes.TrimSpace(target[storedFieldHost]), []byte("null")) {
		if err := validateStringLength(target[storedFieldHost], path+"."+string(storedFieldHost), renderMaxHostname); err != nil {
			return err
		}
	}
	duration, err := jsonInt(target[storedFieldDurationMS], path+".durationMs")
	if err != nil || duration < 0 {
		return fmt.Errorf("invalid report: %s.durationMs must be non-negative", path)
	}
	findings, err := decodeJSONArray(target[storedFieldFindings], path+".findings")
	if err != nil {
		return err
	}
	for i, rawFinding := range findings {
		findingPath := fmt.Sprintf("%s.findings[%d]", path, i)
		finding, err := decodeJSONObject(rawFinding, findingPath)
		if err != nil {
			return err
		}
		if err := requireJSONFields(finding, findingPath, storedFieldCheck, storedFieldReason, storedFieldOutcome, storedFieldTitle, storedFieldObserved, storedFieldDocURL); err != nil {
			return err
		}
		checkID, err := readJSONString(finding[storedFieldCheck], findingPath+"."+string(storedFieldCheck))
		if err != nil {
			return err
		}
		if _, err := catalog.ParseCheckID(checkID); err != nil {
			return fmt.Errorf("invalid report check: %w", err)
		}
		reason, err := readJSONString(finding[storedFieldReason], findingPath+"."+string(storedFieldReason))
		if err != nil {
			return err
		}
		if _, err := catalog.ParseReason(reason); err != nil {
			return fmt.Errorf("invalid report reason: %w", err)
		}
		outcome, err := readJSONString(finding[storedFieldOutcome], findingPath+"."+string(storedFieldOutcome))
		if err != nil {
			return err
		}
		if _, err := catalog.ParseOutcome(outcome); err != nil {
			return fmt.Errorf("invalid report outcome: %w", err)
		}
		if err := validateStringType(finding[storedFieldDocURL], findingPath+"."+string(storedFieldDocURL)); err != nil {
			return err
		}
		if _, err := decodeJSONObject(finding[storedFieldObserved], findingPath+".observed"); err != nil {
			return err
		}
		if anchor, ok := finding[storedFieldAnchor]; ok {
			value, err := readJSONString(anchor, findingPath+"."+string(storedFieldAnchor))
			if err != nil {
				return err
			}
			if _, err := catalog.ParseAnchor(value); err != nil {
				return fmt.Errorf("invalid report anchor: %w", err)
			}
		}
		if err := validateStringLength(finding[storedFieldTitle], findingPath+".title", renderMaxFindingTitle); err != nil {
			return err
		}
	}
	errors, err := decodeJSONArray(target[storedFieldErrors], path+".errors")
	if err != nil {
		return err
	}
	for i, rawError := range errors {
		errorPath := fmt.Sprintf("%s.errors[%d]", path, i)
		entry, err := decodeJSONObject(rawError, errorPath)
		if err != nil {
			return err
		}
		if err := requireJSONFields(entry, errorPath, storedFieldStage, storedFieldCode, storedFieldMessage); err != nil {
			return err
		}
		stage, err := readJSONString(entry[storedFieldStage], errorPath+"."+string(storedFieldStage))
		if err != nil {
			return err
		}
		if _, err := codes.ParseErrorStage(stage); err != nil {
			return fmt.Errorf("invalid report error stage: %w", err)
		}
		code, err := readJSONString(entry[storedFieldCode], errorPath+"."+string(storedFieldCode))
		if err != nil {
			return err
		}
		if _, err := codes.ParseErrorCode(code); err != nil {
			return fmt.Errorf("invalid report error code: %w", err)
		}
		if err := validateStringLength(entry[storedFieldMessage], errorPath+".message", renderMaxErrorMessage); err != nil {
			return err
		}
	}
	observations, err := decodeJSONObject(target[storedFieldObservations], path+".observations")
	if err != nil {
		return err
	}
	if err := requireJSONFields(observations, path+".observations", storedFieldTLS, storedFieldSSH); err != nil {
		return err
	}
	for _, key := range []storedReportField{storedFieldTLS, storedFieldSSH} {
		if err := validateObjectOrNull(observations[key], path+".observations."+string(key)); err != nil {
			return err
		}
	}
	if rawStartTLS, ok := observations[storedFieldSTARTTLS]; ok && string(rawStartTLS) != "null" {
		starttls, err := decodeJSONObject(rawStartTLS, path+".observations.starttls")
		if err != nil {
			return err
		}
		startTLSPath := path + ".observations.starttls"
		if err := requireJSONFields(starttls, startTLSPath, storedFieldGreeting, storedFieldSTARTTLSOffered, storedFieldTLS); err != nil {
			return err
		}
		if err := validateStringLength(starttls[storedFieldGreeting], startTLSPath+".greeting", renderMaxStartTLSGreeting); err != nil {
			return err
		}
		if _, err := jsonBool(starttls[storedFieldSTARTTLSOffered], startTLSPath+".starttlsOffered"); err != nil {
			return err
		}
		_, hasEHLO := starttls[storedFieldEHLOExtensions]
		_, hasCapabilities := starttls[storedFieldCapabilities]
		if hasEHLO == hasCapabilities {
			return fmt.Errorf("invalid report: %s requires exactly one capability array", startTLSPath)
		}
		key := storedFieldEHLOExtensions
		if hasCapabilities {
			key = storedFieldCapabilities
		}
		capabilities, err := decodeJSONArray(starttls[key], startTLSPath+"."+string(key))
		if err != nil {
			return err
		}
		if len(capabilities) > renderMaxStartTLSCapItems {
			return fmt.Errorf("invalid report: %s.%s exceeds %d entries", startTLSPath, key, renderMaxStartTLSCapItems)
		}
		for i, capability := range capabilities {
			if err := validateStringLength(capability, fmt.Sprintf("%s.%s[%d]", startTLSPath, key, i), renderMaxCapabilityLength); err != nil {
				return err
			}
		}
		if _, err := decodeJSONObject(starttls[storedFieldTLS], startTLSPath+".tls"); err != nil {
			return err
		}
	}
	return nil
}

func validateUncheckedArray(raw json.RawMessage) error {
	rows, err := decodeJSONArray(raw, string(storedFieldUnchecked))
	if err != nil {
		return err
	}
	if len(rows) > renderMaxUncheckedItems {
		return fmt.Errorf("invalid report: unchecked exceeds %d entries", renderMaxUncheckedItems)
	}
	for i, rawRow := range rows {
		path := fmt.Sprintf("unchecked[%d]", i)
		row, err := decodeJSONObject(rawRow, path)
		if err != nil {
			return err
		}
		if err := requireJSONFields(row, path, storedFieldKind, storedFieldSubject, storedFieldReason, storedFieldDetail); err != nil {
			return err
		}
		kind, err := readJSONString(row[storedFieldKind], path+"."+string(storedFieldKind))
		if err != nil {
			return err
		}
		if _, err := report.ParseUncheckedKind(kind); err != nil {
			return fmt.Errorf("invalid report unchecked kind: %w", err)
		}
		reason, err := readJSONString(row[storedFieldReason], path+"."+string(storedFieldReason))
		if err != nil {
			return err
		}
		if _, err := report.ParseUncheckedReason(reason); err != nil {
			return fmt.Errorf("invalid report unchecked reason: %w", err)
		}
		if err := validateStringLength(row[storedFieldSubject], path+".subject", renderMaxUncheckedSubject); err != nil {
			return err
		}
		if err := validateStringLength(row[storedFieldDetail], path+".detail", renderMaxUncheckedDetail); err != nil {
			return err
		}
	}
	return nil
}

func validateInventory(raw json.RawMessage) error {
	inventory, err := decodeJSONObject(raw, string(storedFieldInventory))
	if err != nil {
		return err
	}
	for key, limit := range map[storedReportField]int{storedFieldHostname: renderMaxHostname, storedFieldPlatform: renderMaxPlatform} {
		if value, ok := inventory[key]; ok {
			if err := validateStringLength(value, "inventory."+string(key), limit); err != nil {
				return err
			}
		}
	}
	if rawNames, ok := inventory[storedFieldNames]; ok {
		names, err := decodeJSONObject(rawNames, "inventory.names")
		if err != nil {
			return err
		}
		if raw, ok := names[storedFieldSources]; ok {
			sources, err := decodeJSONArray(raw, "inventory.names.sources")
			if err != nil {
				return err
			}
			for i, source := range sources {
				value, err := readJSONString(source, fmt.Sprintf("inventory.names.sources[%d]", i))
				if err != nil {
					return err
				}
				if _, err := report.ParseNameSource(value); err != nil {
					return fmt.Errorf("invalid report name source: %w", err)
				}
			}
		}
		if raw, ok := names[storedFieldCount]; ok {
			count, err := jsonInt(raw, "inventory.names.count")
			if err != nil || count < 0 {
				return errors.New("invalid report: inventory.names.count must be non-negative")
			}
		}
	}
	if rawSockets, ok := inventory[storedFieldSockets]; ok {
		sockets, err := decodeJSONArray(rawSockets, "inventory.sockets")
		if err != nil {
			return err
		}
		if len(sockets) > renderMaxSockets {
			return fmt.Errorf("invalid report: inventory.sockets exceeds %d entries", renderMaxSockets)
		}
		for i, rawSocket := range sockets {
			path := fmt.Sprintf("inventory.sockets[%d]", i)
			socket, err := decodeJSONObject(rawSocket, path)
			if err != nil {
				return err
			}
			if err := requireJSONFields(socket, path, storedFieldProto, storedFieldBind, storedFieldPort, storedFieldScope, storedFieldUID, storedFieldProcess, storedFieldNetNS, storedFieldIdentified, storedFieldHint, storedFieldTargets); err != nil {
				return err
			}
			proto, err := readJSONString(socket[storedFieldProto], path+"."+string(storedFieldProto))
			if err != nil {
				return err
			}
			if _, err := report.ParseSocketProto(proto); err != nil {
				return fmt.Errorf("invalid report socket protocol: %w", err)
			}
			scope, err := readJSONString(socket[storedFieldScope], path+"."+string(storedFieldScope))
			if err != nil {
				return err
			}
			if _, err := report.ParseSocketScope(scope); err != nil {
				return fmt.Errorf("invalid report socket scope: %w", err)
			}
			identified, err := readJSONString(socket[storedFieldIdentified], path+"."+string(storedFieldIdentified))
			if err != nil {
				return err
			}
			if _, err := report.ParseSocketIdentified(identified); err != nil {
				return fmt.Errorf("invalid report socket identification: %w", err)
			}
			for key, limit := range map[storedReportField]int{storedFieldBind: renderMaxSocketBind, storedFieldNetNS: renderMaxSocketNetNS} {
				if err := validateStringLength(socket[key], path+"."+string(key), limit); err != nil {
					return err
				}
			}
			port, err := jsonInt(socket[storedFieldPort], path+".port")
			if err != nil || port < 0 || port > renderMaxReportPort {
				return fmt.Errorf("invalid report: %s.port out of range", path)
			}
			uid, err := jsonInt(socket[storedFieldUID], path+".uid")
			if err != nil || uid < 0 {
				return fmt.Errorf("invalid report: %s.uid must be non-negative", path)
			}
			for key, limit := range map[storedReportField]int{storedFieldProcess: renderMaxSocketProcess, storedFieldHint: renderMaxSocketHint} {
				if value, ok := socket[key]; ok && string(value) != "null" {
					if err := validateStringLength(value, path+"."+string(key), limit); err != nil {
						return err
					}
				}
			}
			if value, ok := socket[storedFieldBannerPrefix]; ok {
				if err := validateStringLength(value, path+".bannerPrefix", renderMaxSocketBanner); err != nil {
					return err
				}
			}
			targets, err := decodeJSONArray(socket[storedFieldTargets], path+".targets")
			if err != nil {
				return err
			}
			if len(targets) > renderMaxSocketTargets {
				return fmt.Errorf("invalid report: %s.targets exceeds %d entries", path, renderMaxSocketTargets)
			}
			for j, target := range targets {
				if err := validateStringLength(target, fmt.Sprintf("%s.targets[%d]", path, j), renderMaxSocketTargetLength); err != nil {
					return err
				}
			}
		}
	}
	if rawFiles, ok := inventory[storedFieldFiles]; ok {
		files, err := decodeJSONArray(rawFiles, "inventory.files")
		if err != nil {
			return err
		}
		if len(files) > renderMaxFiles {
			return fmt.Errorf("invalid report: inventory.files exceeds %d entries", renderMaxFiles)
		}
		for i, rawFile := range files {
			path := fmt.Sprintf("inventory.files[%d]", i)
			file, err := decodeJSONObject(rawFile, path)
			if err != nil {
				return err
			}
			if err := requireJSONFields(file, path, storedFieldPath, storedFieldTool, storedFieldReadable); err != nil {
				return err
			}
			if err := jsonBoolValue(file[storedFieldReadable], path+".readable"); err != nil {
				return err
			}
			for key, limit := range map[storedReportField]int{storedFieldPath: renderMaxFilePath, storedFieldTool: renderMaxFileTool, storedFieldResolved: renderMaxFileResolved} {
				if value, ok := file[key]; ok {
					if err := validateStringLength(value, path+"."+string(key), limit); err != nil {
						return err
					}
				}
			}
		}
	}
	if rawSoftware, ok := inventory[storedFieldSoftware]; ok {
		software, err := decodeJSONArray(rawSoftware, "inventory.software")
		if err != nil {
			return err
		}
		if len(software) > renderMaxSoftware {
			return fmt.Errorf("invalid report: inventory.software exceeds %d entries", renderMaxSoftware)
		}
		for i, rawItem := range software {
			path := fmt.Sprintf("inventory.software[%d]", i)
			item, err := decodeJSONObject(rawItem, path)
			if err != nil {
				return err
			}
			if err := requireJSONFields(item, path, storedFieldPackage, storedFieldVersion, storedFieldSource, storedFieldHint); err != nil {
				return err
			}
			source, err := readJSONString(item[storedFieldSource], path+"."+string(storedFieldSource))
			if err != nil {
				return err
			}
			if _, err := report.ParseSoftwareSource(source); err != nil {
				return fmt.Errorf("invalid report software source: %w", err)
			}
			for key := range map[storedReportField]bool{storedFieldPackage: true, storedFieldVersion: true, storedFieldHint: true} {
				if err := validateStringLength(item[key], path+"."+string(key), renderMaxSoftwareText); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func validateCoverage(raw json.RawMessage) error {
	coverage, err := decodeJSONObject(raw, string(storedFieldCoverage))
	if err != nil {
		return err
	}
	if err := requireJSONFields(coverage, string(storedFieldCoverage), storedFieldSourcesExamined, storedFieldSourcesSkipped, storedFieldProtocolsSupported, storedFieldProtocolsNotSupported, storedFieldNotes); err != nil {
		return err
	}
	limits := map[storedReportField]int{storedFieldSourcesExamined: renderMaxCoverageSources, storedFieldSourcesSkipped: renderMaxCoverageSkipped, storedFieldProtocolsSupported: renderMaxCoverageSupported, storedFieldProtocolsNotSupported: renderMaxCoverageUnsupported, storedFieldNotes: renderMaxCoverageNotes}
	arrays := map[storedReportField][]json.RawMessage{}
	for key, limit := range limits {
		rows, err := decodeJSONArray(coverage[key], "coverage."+string(key))
		if err != nil {
			return err
		}
		if len(rows) > limit {
			return fmt.Errorf("invalid report: coverage.%s exceeds %d entries", key, limit)
		}
		arrays[key] = rows
	}
	for i, note := range arrays[storedFieldNotes] {
		if err := validateStringLength(note, fmt.Sprintf("coverage.notes[%d]", i), renderMaxCoverageNoteLength); err != nil {
			return err
		}
	}
	for i, rawSource := range arrays[storedFieldSourcesExamined] {
		value, err := readJSONString(rawSource, fmt.Sprintf("coverage.%s[%d]", storedFieldSourcesExamined, i))
		if err != nil {
			return err
		}
		if _, err := catalog.ParseCoverageSource(value); err != nil {
			return fmt.Errorf("invalid report coverage source: %w", err)
		}
	}
	for i, rawProtocol := range arrays[storedFieldProtocolsSupported] {
		value, err := readJSONString(rawProtocol, fmt.Sprintf("coverage.%s[%d]", storedFieldProtocolsSupported, i))
		if err != nil {
			return err
		}
		if _, err := catalog.ParseSupportedProtocol(value); err != nil {
			return fmt.Errorf("invalid report supported protocol: %w", err)
		}
	}
	for i, rawSkip := range arrays[storedFieldSourcesSkipped] {
		path := fmt.Sprintf("coverage.sourcesSkipped[%d]", i)
		row, err := decodeJSONObject(rawSkip, path)
		if err != nil {
			return err
		}
		if err := requireJSONFields(row, path, storedFieldSource, storedFieldReason); err != nil {
			return err
		}
		source, err := readJSONString(row[storedFieldSource], path+"."+string(storedFieldSource))
		if err != nil {
			return err
		}
		if _, err := catalog.ParseCoverageSource(source); err != nil {
			return fmt.Errorf("invalid report coverage source: %w", err)
		}
		reason, err := readJSONString(row[storedFieldReason], path+"."+string(storedFieldReason))
		if err != nil {
			return err
		}
		if _, err := catalog.ParseSkippedReason(reason); err != nil {
			return fmt.Errorf("invalid report skipped reason: %w", err)
		}
	}
	for i, rawProtocol := range arrays[storedFieldProtocolsNotSupported] {
		path := fmt.Sprintf("coverage.protocolsNotSupported[%d]", i)
		row, err := decodeJSONObject(rawProtocol, path)
		if err != nil {
			return err
		}
		if err := requireJSONFields(row, path, storedFieldProtocol, storedFieldPorts, storedFieldTransport, storedFieldReason); err != nil {
			return err
		}
		protocol, err := readJSONString(row[storedFieldProtocol], path+"."+string(storedFieldProtocol))
		if err != nil {
			return err
		}
		if _, err := catalog.ParseCoverageProtocol(protocol); err != nil {
			return fmt.Errorf("invalid report coverage protocol: %w", err)
		}
		transport, err := readJSONString(row[storedFieldTransport], path+"."+string(storedFieldTransport))
		if err != nil {
			return err
		}
		if _, err := catalog.ParseCoverageTransport(transport); err != nil {
			return fmt.Errorf("invalid report coverage transport: %w", err)
		}
		reason, err := readJSONString(row[storedFieldReason], path+"."+string(storedFieldReason))
		if err != nil {
			return err
		}
		if _, err := catalog.ParseCoverageReason(reason); err != nil {
			return fmt.Errorf("invalid report coverage reason: %w", err)
		}
		ports, err := decodeJSONArray(row[storedFieldPorts], path+".ports")
		if err != nil {
			return err
		}
		if len(ports) > renderMaxCoveragePorts {
			return fmt.Errorf("invalid report: %s.ports exceeds %d entries", path, renderMaxCoveragePorts)
		}
		for j, rawPort := range ports {
			port, err := jsonInt(rawPort, fmt.Sprintf("%s.ports[%d]", path, j))
			if err != nil || port < 0 || port > renderMaxReportPort {
				return fmt.Errorf("invalid report: %s.ports[%d] out of range", path, j)
			}
		}
	}
	return nil
}

func decodeJSONObject(raw json.RawMessage, path string) (map[storedReportField]json.RawMessage, error) {
	var value map[storedReportField]json.RawMessage
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		return nil, fmt.Errorf("invalid report: %s must be an object", path)
	}
	return value, nil
}
func decodeJSONArray(raw json.RawMessage, path string) ([]json.RawMessage, error) {
	var value []json.RawMessage
	if err := json.Unmarshal(raw, &value); err != nil || value == nil {
		return nil, fmt.Errorf("invalid report: %s must be an array", path)
	}
	return value, nil
}
func requireJSONFields(object map[storedReportField]json.RawMessage, path string, fields ...storedReportField) error {
	for _, field := range fields {
		if _, ok := object[field]; !ok {
			return fmt.Errorf("invalid report: missing %s.%s", path, field)
		}
	}
	return nil
}
func validateStringType(raw json.RawMessage, path string) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '"' {
		return fmt.Errorf("invalid report: %s must be a string", path)
	}
	var value string
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return fmt.Errorf("invalid report: %s must be a string", path)
	}
	return nil
}

func readJSONString(raw json.RawMessage, path string) (string, error) {
	if err := validateStringType(raw, path); err != nil {
		return "", err
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return "", fmt.Errorf("invalid report: %s must be a string", path)
	}
	return value, nil
}

func validateObjectOrNull(raw json.RawMessage, path string) error {
	trimmed := bytes.TrimSpace(raw)
	if bytes.Equal(trimmed, []byte("null")) {
		return nil
	}
	_, err := decodeJSONObject(trimmed, path)
	return err
}

func jsonBool(raw json.RawMessage, path string) (bool, error) {
	trimmed := bytes.TrimSpace(raw)
	if !bytes.Equal(trimmed, []byte("true")) && !bytes.Equal(trimmed, []byte("false")) {
		return false, fmt.Errorf("invalid report: %s must be a boolean", path)
	}
	var value bool
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return false, fmt.Errorf("invalid report: %s must be a boolean", path)
	}
	return value, nil
}

func jsonBoolValue(raw json.RawMessage, path string) error { _, err := jsonBool(raw, path); return err }

func validateStringLength(raw json.RawMessage, path string, limit int) error {
	if err := validateStringType(raw, path); err != nil {
		return err
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return fmt.Errorf("invalid report: %s must be a string", path)
	}
	if utf8.RuneCountInString(value) > limit {
		return fmt.Errorf("invalid report: %s exceeds %d characters", path, limit)
	}
	return nil
}

func jsonInt(raw json.RawMessage, path string) (int, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || (trimmed[0] != '-' && (trimmed[0] < '0' || trimmed[0] > '9')) {
		return 0, fmt.Errorf("invalid report: %s must be an integer", path)
	}
	var value int
	if err := json.Unmarshal(trimmed, &value); err != nil {
		return 0, fmt.Errorf("invalid report: %s must be an integer", path)
	}
	return value, nil
}
