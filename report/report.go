// SPDX-License-Identifier: Apache-2.0
package report

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"reflect"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	sshchecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/ssh"
	tlschecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/tls"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/sanitize"
)

// BoundObserved caps each finding's serialized evidence at 4 KiB.
func BoundObserved(observed map[string]any) map[string]any {
	data, err := json.Marshal(observed)
	if err != nil {
		return map[string]any{"truncated": true}
	}
	if len(data) <= 4096 {
		return observed
	}
	digest := sha256.Sum256(data)
	return map[string]any{"truncated": true, "sha256": fmt.Sprintf("%x", digest), "originalBytes": len(data)}
}

const SchemaVersion = "pqgrade-report/v1"

type Scanner struct {
	Name           string `json:"name"`
	Version        string `json:"version"`
	Commit         string `json:"commit"`
	CatalogVersion string `json:"catalogVersion"`
}
type Summary struct {
	Targets int `json:"targets"`
	Pass    int `json:"pass"`
	Warn    int `json:"warn"`
	Fail    int `json:"fail"`
	Error   int `json:"error"`
}
type Error struct {
	Stage   string `json:"stage"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
type Finding struct {
	Check    catalog.CheckID `json:"check"`
	Reason   catalog.Reason  `json:"reason"`
	Outcome  catalog.Outcome `json:"outcome"`
	Anchor   catalog.Anchor  `json:"anchor,omitempty"`
	Title    string          `json:"title"`
	Observed map[string]any  `json:"observed"`
	DocURL   string          `json:"docUrl"`
}
type Observations struct {
	TLS any `json:"tls"`
	SSH any `json:"ssh"`
	// STARTTLS observations must include ehloExtensions or capabilities, even when empty.
	STARTTLS any `json:"starttls,omitempty"`
	Local    any `json:"local,omitempty"`
}
type Target struct {
	ID           string          `json:"id"`
	Tool         catalog.ToolID  `json:"tool"`
	Address      string          `json:"address"`
	Name         string          `json:"name"`
	Host         *string         `json:"host"`
	Source       TargetSource    `json:"source,omitempty"`
	Verdict      catalog.Outcome `json:"verdict"`
	Findings     []Finding       `json:"findings"`
	Observations Observations    `json:"observations"`
	Errors       []Error         `json:"errors"`
	DurationMS   int64           `json:"durationMs"`
}
type Mode string
type Privilege string
type UncheckedReason string
type TargetSource string
type SocketProto string
type SocketScope string
type SocketIdentified string
type UncheckedKind string
type SoftwareSource string
type NameSource string

const (
	ModeScan         Mode      = "scan"
	ModeCheck        Mode      = "check"
	ModeDiscover     Mode      = "discover"
	PrivilegeDefault Privilege = "default"
	PrivilegeRoot    Privilege = "root"
)

const (
	TargetSourceArgument    TargetSource = "argument"
	TargetSourceTargetsFile TargetSource = "targets-file"
	TargetSourceDiscovery   TargetSource = "discovery"
	TargetSourceNmap        TargetSource = "nmap"
)

const (
	SocketTCP SocketProto = "tcp"
	SocketUDP SocketProto = "udp"
)

const (
	ScopeLoopback  SocketScope = "loopback"
	ScopeLinkLocal SocketScope = "link_local"
	ScopePrivate   SocketScope = "private"
	ScopeReserved  SocketScope = "reserved"
	ScopePublic    SocketScope = "public"
)

const (
	IdentifiedTLS      SocketIdentified = "tls"
	IdentifiedSSH      SocketIdentified = "ssh"
	IdentifiedSMTP     SocketIdentified = "smtp"
	IdentifiedIMAP     SocketIdentified = "imap"
	IdentifiedPOP3     SocketIdentified = "pop3"
	IdentifiedUnknown  SocketIdentified = "unknown"
	IdentifiedSkipped  SocketIdentified = "skipped"
	IdentifiedExcluded SocketIdentified = "excluded"
)

const (
	UncheckedKindSocket    UncheckedKind = "socket"
	UncheckedKindFile      UncheckedKind = "file"
	UncheckedKindName      UncheckedKind = "name"
	UncheckedKindUDP       UncheckedKind = "udp"
	UncheckedKindPlatform  UncheckedKind = "platform"
	UncheckedKindPackage   UncheckedKind = "package"
	UncheckedKindUnchecked UncheckedKind = "unchecked"
)

const (
	SoftwareSourceDPKG   SoftwareSource = "dpkg"
	SoftwareSourcePacman SoftwareSource = "pacman"
)

const (
	NameSourceFlag            NameSource = "flag"
	NameSourceCaddyfile       NameSource = "caddyfile"
	NameSourceCaddyJSON       NameSource = "caddy-json"
	NameSourceNginx           NameSource = "nginx"
	NameSourcePostfix         NameSource = "postfix"
	NameSourceCertificateSANs NameSource = "certificate-sans"
	NameSourceHostname        NameSource = "hostname"
)

const (
	UncheckedUnknownProtocol           UncheckedReason = "unknown_protocol"
	UncheckedPlaintextOrUnknown        UncheckedReason = "plaintext_or_unknown"
	UncheckedSniffInconclusive         UncheckedReason = "sniff_inconclusive"
	UncheckedTLSNameUnknown            UncheckedReason = "tls_name_unknown"
	UncheckedUDPNotProbeable           UncheckedReason = "udp_not_probeable"
	UncheckedRootRequired              UncheckedReason = "root_required"
	UncheckedNoTool                    UncheckedReason = "no_tool"
	UncheckedUnreachable               UncheckedReason = "unreachable"
	UncheckedSymlinkEscape             UncheckedReason = "symlink_escape"
	UncheckedPathOutsideRoots          UncheckedReason = "path_outside_roots"
	UncheckedNotRegularFile            UncheckedReason = "not_regular_file"
	UncheckedForeignKeyring            UncheckedReason = "foreign_keyring"
	UncheckedTruncated                 UncheckedReason = "truncated"
	UncheckedUnsupportedPackageManager UncheckedReason = "unsupported_package_manager"
	UncheckedUnsupportedPlatform       UncheckedReason = "unsupported_platform"
)

type Inventory struct {
	Hostname string     `json:"hostname,omitempty"`
	Platform string     `json:"platform,omitempty"`
	Sockets  []Socket   `json:"sockets,omitempty"`
	Names    Names      `json:"names,omitempty"`
	Files    []File     `json:"files,omitempty"`
	Software []Software `json:"software,omitempty"`
}
type Socket struct {
	Proto        SocketProto      `json:"proto"`
	Bind         string           `json:"bind"`
	Port         int              `json:"port"`
	Scope        SocketScope      `json:"scope"`
	UID          int              `json:"uid"`
	Process      *string          `json:"process"`
	NetNS        string           `json:"netns"`
	Identified   SocketIdentified `json:"identified"`
	Hint         *string          `json:"hint"`
	BannerPrefix string           `json:"bannerPrefix,omitempty"`
	Targets      []string         `json:"targets"`
}

func (s Socket) MarshalJSON() ([]byte, error) {
	type socketJSON Socket
	if s.Targets == nil {
		s.Targets = []string{}
	}
	return json.Marshal(socketJSON(s))
}

type Names struct {
	Sources []NameSource `json:"sources,omitempty"`
	Count   int          `json:"count,omitempty"`
}
type File struct {
	Path     string `json:"path"`
	Tool     string `json:"tool"`
	Readable bool   `json:"readable"`
	Resolved string `json:"resolved,omitempty"`
}
type Software struct {
	Package string         `json:"package"`
	Version string         `json:"version"`
	Source  SoftwareSource `json:"source"`
	Hint    string         `json:"hint"`
}
type Unchecked struct {
	Kind    UncheckedKind   `json:"kind"`
	Subject string          `json:"subject"`
	Reason  UncheckedReason `json:"reason"`
	Detail  string          `json:"detail"`
}
type Coverage struct {
	SourcesExamined       []catalog.CoverageSource    `json:"sourcesExamined"`
	SourcesSkipped        []CoverageSkipped           `json:"sourcesSkipped"`
	ProtocolsSupported    []catalog.SupportedProtocol `json:"protocolsSupported"`
	ProtocolsNotSupported []CoverageProtocol          `json:"protocolsNotSupported"`
	Notes                 []string                    `json:"notes"`
}
type CoverageSkipped struct {
	Source catalog.CoverageSource `json:"source"`
	Reason catalog.SkippedReason  `json:"reason"`
}
type CoverageProtocol struct {
	Protocol  catalog.CoverageProtocol  `json:"protocol"`
	Ports     []int                     `json:"ports"`
	Transport catalog.CoverageTransport `json:"transport"`
	Reason    catalog.CoverageReason    `json:"reason"`
}

func NewCoverage() Coverage {
	return Coverage{
		SourcesExamined:       []catalog.CoverageSource{},
		SourcesSkipped:        []CoverageSkipped{},
		ProtocolsSupported:    []catalog.SupportedProtocol{},
		ProtocolsNotSupported: []CoverageProtocol{},
		Notes:                 []string{},
	}
}

type Report struct {
	Mode          Mode            `json:"mode,omitempty"`
	Privilege     Privilege       `json:"privilege,omitempty"`
	Inventory     *Inventory      `json:"inventory,omitempty"`
	Unchecked     []Unchecked     `json:"unchecked,omitempty"`
	Coverage      *Coverage       `json:"coverage,omitempty"`
	SchemaVersion string          `json:"schemaVersion"`
	Scanner       Scanner         `json:"scanner"`
	Profile       catalog.Profile `json:"profile"`
	GeneratedAt   time.Time       `json:"generatedAt"`
	Targets       []Target        `json:"targets"`
	Summary       Summary         `json:"summary"`
}

func New(profile catalog.Profile, version, commit string) Report {
	return Report{SchemaVersion: SchemaVersion, Scanner: Scanner{Name: "pqgrade", Version: version, Commit: commit, CatalogVersion: catalog.CatalogVersion}, Profile: profile, GeneratedAt: time.Now().UTC(), Targets: []Target{}}
}
func (r *Report) Recount() {
	r.Summary = Summary{Targets: len(r.Targets)}
	for _, t := range r.Targets {
		switch t.Verdict {
		case catalog.Pass:
			r.Summary.Pass++
		case catalog.Warn:
			r.Summary.Warn++
		case catalog.Fail:
			r.Summary.Fail++
		case catalog.Error:
			r.Summary.Error++
		}
	}
}
func (r Report) JSON(w io.Writer) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(r)
}
func (r Report) Text(w io.Writer) error {
	showHint := false
	for _, t := range r.Targets {
		id := sanitize.Remote([]byte(t.ID), 1024)
		name := sanitize.Remote([]byte(t.Name), 256)
		header := id + "  " + strings.ToUpper(string(t.Verdict))
		if name != "" && !strings.EqualFold(name, addressHost(t.Address)) {
			header += "  " + name
		}
		if utf8.RuneCountInString(header) <= 100 {
			if _, e := fmt.Fprintln(w, header); e != nil {
				return e
			}
		} else {
			for i, line := range wrapText(header, 2, 100) {
				if i > 0 {
					line = "  " + line
				}
				if _, e := fmt.Fprintln(w, line); e != nil {
					return e
				}
			}
		}
		findings := append([]Finding(nil), t.Findings...)
		sort.Slice(findings, func(i, j int) bool {
			iRank, jRank := outcomeRank(findings[i].Outcome), outcomeRank(findings[j].Outcome)
			if iRank != jRank {
				return iRank < jRank
			}
			return findings[i].Reason < findings[j].Reason
		})
		for _, f := range findings {
			if f.Outcome == catalog.Warn || f.Outcome == catalog.Fail {
				showHint = true
			}
			annotation := profileAnnotation(r.Profile, f)
			prefix := fmt.Sprintf("  %s  %s  ", f.Outcome, f.Reason)
			indent := utf8.RuneCountInString(prefix)
			for i, line := range wrapText(f.Title+annotation.summarySuffix, indent, 100) {
				if i == 0 {
					line = prefix + line
				} else {
					line = strings.Repeat(" ", indent) + line
				}
				if _, e := fmt.Fprintln(w, line); e != nil {
					return e
				}
			}
			detailIndent := 2 + len(string(f.Outcome)) + 2 + len(string(f.Reason)) + 2
			for _, detail := range []string{observedText(f.Reason, f.Title, f.Observed, t.Observations), annotation.detail} {
				if detail == "" {
					continue
				}
				prefix := strings.Repeat(" ", detailIndent)
				for _, line := range wrapText(detail, detailIndent, 100) {
					if _, e := fmt.Fprintf(w, "%s%s\n", prefix, line); e != nil {
						return e
					}
				}
			}
		}
		for _, e := range t.Errors {
			if _, err := fmt.Fprintf(w, "  error %-16s %s\n", sanitize.Remote([]byte(e.Code), 64), sanitize.Remote([]byte(e.Message), 256)); err != nil {
				return err
			}
		}
	}
	if showHint {
		if _, err := io.WriteString(w, "Run \"pqgrade explain <reason>\" for what it means and how to fix it.\n"); err != nil {
			return err
		}
	}
	targetLabel := "targets"
	if r.Summary.Targets == 1 {
		targetLabel = "target"
	}
	_, err := fmt.Fprintf(w, "Summary: %d %s, %d pass, %d warn, %d fail, %d error\n", r.Summary.Targets, targetLabel, r.Summary.Pass, r.Summary.Warn, r.Summary.Fail, r.Summary.Error)
	return err
}

func addressHost(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}

func outcomeRank(outcome catalog.Outcome) int {
	switch outcome {
	case catalog.Fail:
		return 0
	case catalog.Warn:
		return 1
	case catalog.Error:
		return 2
	case catalog.Pass:
		return 3
	case catalog.Info:
		return 4
	case catalog.Skipped:
		return 5
	default:
		return 6
	}
}

type annotation struct {
	summarySuffix string
	detail        string
}

func profileAnnotation(profile catalog.Profile, finding Finding) annotation {
	if profile != catalog.Pragmatic && profile != catalog.CNSA {
		return annotation{}
	}
	_, spec, ok := catalog.ReasonByCode(string(finding.Reason))
	if !ok || (finding.Outcome != catalog.Warn && finding.Outcome != catalog.Fail) {
		return annotation{}
	}
	other := catalog.Pragmatic
	if profile == catalog.Pragmatic {
		other = catalog.CNSA
	}
	otherOutcome := spec.Outcomes[other]
	if finding.Outcome == otherOutcome {
		return annotation{}
	}
	if profileStrictness(finding.Outcome) <= profileStrictness(otherOutcome) {
		return annotation{summarySuffix: fmt.Sprintf(" [%s: %s]", other, otherOutcome)}
	}
	note := spec.Notes[profile]
	if note == "" {
		return annotation{}
	}
	return annotation{detail: sanitize.Remote([]byte(note), 256)}
}

func profileStrictness(outcome catalog.Outcome) int {
	switch outcome {
	case catalog.Fail:
		return 3
	case catalog.Warn:
		return 2
	case catalog.Pass, catalog.Info, catalog.Skipped:
		return 1
	default:
		return 0
	}
}

var evidenceKeysByReason = map[catalog.Reason][]string{
	"tls.groups.default_hybrid_cnsa":            {"selectedGroup"},
	"tls.groups.default_hybrid":                 {"selectedGroup"},
	"tls.groups.default_classical_pq_available": {"selectedGroup", "hybridsAcceptedAlone"},
	"tls.groups.default_classical_no_pq":        {"selectedGroup"},
	"tls.groups.classical_accepted_alone":       {"classicalAcceptedAlone"},
	"tls.groups.p384_accepted_alone":            {"classicalAcceptedAlone"},
	"tls.groups.p521_accepted_alone":            {"classicalAcceptedAlone"},
	"tls.groups.no_interim_fallback":            {"interimResults"},
	"tls.groups.pq_only":                        {"rejectedAlone"},
	"tls.groups.inconclusive":                   {"inconclusive"},
	"tls.versions.tls13_only":                   {},
	"tls.versions.tls12_accepted":               {},
	"tls.versions.tls13_unsupported":            {"baselineVersion"},
	"tls.versions.inconclusive":                 {"errorCode"},
	"tls.certificate.key_mldsa_87":              {"keyAlgorithm", "issuerCommonName"},
	"tls.certificate.key_mldsa_44_or_65":        {"keyAlgorithm", "issuerCommonName"},
	"tls.certificate.key_rsa_3072_or_more":      {"keyAlgorithm", "issuerCommonName"},
	"tls.certificate.key_p384":                  {"keyAlgorithm", "issuerCommonName"},
	"tls.certificate.key_p521":                  {"keyAlgorithm", "issuerCommonName"},
	"tls.certificate.key_p256":                  {"keyAlgorithm", "issuerCommonName"},
	"tls.certificate.key_other_ecdsa":           {"keyAlgorithm", "issuerCommonName"},
	"tls.certificate.key_ed25519":               {"keyAlgorithm", "issuerCommonName"},
	"tls.certificate.key_dsa":                   {"keyAlgorithm", "issuerCommonName"},
	"tls.certificate.key_rsa_2048_to_3071":      {"keyAlgorithm", "issuerCommonName"},
	"tls.certificate.key_rsa_below_2048":        {"keyAlgorithm", "issuerCommonName"},
	"tls.certificate.signature_sha1":            {"signatureAlgorithm"},
	"tls.certificate.signature_md5":             {"signatureAlgorithm"},
	"tls.certificate.chain_below_leaf":          {"chainKeyAlgorithms"},
	"ssh.kex.mlkem_hybrid_offered":              {"kexOffered"},
	"ssh.kex.mlkem1024_p384_offered":            {"kexOffered"},
	"ssh.kex.sntrup_only_pq_offered":            {"kexOffered"},
	"ssh.kex.no_pq_kex_offered":                 {"kexOffered"},
	"ssh.kex.weak_curve_kex_offered":            {"kexOffered"},
	"ssh.kex.ecdh_p384_offered":                 {"kexOffered"},
	"ssh.kex.ecdh_p521_offered":                 {"kexOffered"},
	"ssh.kex.ffdh_3072_or_more_offered":         {"kexOffered"},
	"ssh.kex.dh_gex_offered":                    {"kexOffered"},
	"ssh.kex.weak_kex_offered":                  {"kexOffered"},
	"ssh.hostkeys.mldsa_hybrid_offered":         {"hostKeysOffered"},
	"ssh.hostkeys.no_pq_hostkey_offered":        {"hostKeysOffered"},
	"ssh.hostkeys.ecdsa_p256_offered":           {"hostKeysOffered"},
	"ssh.hostkeys.ecdsa_p384_offered":           {"hostKeysOffered"},
	"ssh.hostkeys.ecdsa_p521_offered":           {"hostKeysOffered"},
	"ssh.hostkeys.ed25519_offered":              {"hostKeysOffered"},
	"ssh.hostkeys.rsa_offered":                  {"hostKeysOffered"},
	"ssh.hostkeys.dsa_offered":                  {"hostKeysOffered"},
	"ssh.version.openssh_10_6_or_later":         {"banner"},
	"ssh.version.openssh_9_9_to_10_5":           {"banner"},
	"ssh.version.openssh_below_9_9":             {"banner"},
	"ssh.version.not_openssh_or_hidden":         {"banner"},
}

func observedText(reason catalog.Reason, summary string, observed map[string]any, observations Observations) string {
	keys, known := evidenceKeysByReason[reason]
	if !known {
		return ""
	}
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		if key == "interimResults" {
			if value := interimResults(observed); value != "" {
				parts = append(parts, value)
			}
			continue
		}
		if key == "issuerCommonName" {
			if value := issuerCommonName(observations.TLS); value != "" {
				parts = append(parts, "issuer CN: "+quoteRemote(value))
			}
			continue
		}
		value, ok := observed[key]
		if !ok {
			continue
		}
		label := evidenceLabel(key)
		if key == "kexOffered" || key == "hostKeysOffered" {
			value = relevantOffered(reason, observedStrings(value))
		}
		if key == "classicalAcceptedAlone" {
			value = relevantClassical(reason, observedStrings(value))
		}
		if key == "rejectedAlone" {
			value = relevantRejected(reason, observedStrings(value))
		}
		if key == "keyAlgorithm" {
			algorithm, ok := value.(string)
			if !ok || strings.EqualFold(strings.TrimPrefix(summary, "Leaf uses "), algorithm) {
				continue
			}
		}
		if key == "banner" {
			if banner, ok := value.(string); ok {
				parts = append(parts, "banner: "+quoteRemote(banner))
			}
			continue
		}
		if rendered, ok := renderEvidenceValue(value); ok && rendered != "" {
			parts = append(parts, label+": "+rendered)
		}
	}
	return strings.Join(parts, "; ")
}

func evidenceLabel(key string) string {
	switch key {
	case "selectedGroup":
		return "selected"
	case "classicalAcceptedAlone":
		return "accepted alone"
	case "hybridsAcceptedAlone":
		return "hybrids accepted alone"
	case "rejectedAlone":
		return "rejected alone"
	case "keyAlgorithm":
		return "leaf key"
	case "signatureAlgorithm":
		return "signature"
	case "chainKeyAlgorithms":
		return "chain keys"
	case "kexOffered", "hostKeysOffered":
		return "offered"
	case "baselineVersion":
		return "observed version"
	case "errorCode":
		return "probe error"
	case "inconclusive":
		return "inconclusive"
	case "banner":
		return "banner"
	default:
		return key
	}
}

func relevantClassical(reason catalog.Reason, values []string) []string {
	switch reason {
	case "tls.groups.classical_accepted_alone":
		filtered := make([]string, 0, 2)
		for _, value := range values {
			if tlschecks.IsWeakClassicalGroup(value) {
				filtered = append(filtered, value)
			}
		}
		return filtered
	case "tls.groups.p384_accepted_alone":
		return keepNames(values, "P-384")
	case "tls.groups.p521_accepted_alone":
		return keepNames(values, "P-521")
	default:
		return values
	}
}

func relevantRejected(reason catalog.Reason, values []string) []string {
	switch reason {
	case "tls.groups.pq_only":
		return keepNames(values, "X25519", "P-256", "P-384", "P-521")
	default:
		return values
	}
}

func relevantOffered(reason catalog.Reason, values []string) []string {
	filtered := make([]string, 0, len(values))
	for _, value := range values {
		match := true
		if strings.HasPrefix(string(reason), "ssh.kex.") {
			match = sshchecks.KEXMatches(reason, value)
		} else if strings.HasPrefix(string(reason), "ssh.hostkeys.") {
			match = sshchecks.HostKeyMatches(reason, value)
		}
		if match {
			filtered = append(filtered, value)
		}
	}
	return filtered
}

func keepNames(values []string, names ...string) []string {
	allowed := make(map[string]bool, len(names))
	for _, name := range names {
		allowed[name] = true
	}
	filtered := make([]string, 0, len(values))
	for _, value := range values {
		if allowed[value] {
			filtered = append(filtered, value)
		}
	}
	return filtered
}

func interimResults(observed map[string]any) string {
	rejected := observedStrings(observed["rejectedAlone"])
	accepted := observedStrings(observed["classicalAcceptedAlone"])
	values := make([]string, 0, 2)
	for _, name := range []string{"P-384", "P-521"} {
		result := "unknown"
		if containsName(rejected, name) {
			result = "rejected"
		} else if containsName(accepted, name) {
			result = "accepted"
		}
		values = append(values, name+": "+result)
	}
	return strings.Join(values, ", ")
}

func containsName(values []string, name string) bool {
	for _, value := range values {
		if value == name {
			return true
		}
	}
	return false
}

func observedStrings(value any) []string {
	switch value := value.(type) {
	case []string:
		return append([]string(nil), value...)
	case []any:
		var out []string
		for _, item := range value {
			if text, ok := item.(string); ok {
				out = append(out, text)
			}
		}
		return out
	default:
		reflected := reflect.ValueOf(value)
		if !reflected.IsValid() || (reflected.Kind() != reflect.Slice && reflected.Kind() != reflect.Array) {
			return nil
		}
		var out []string
		for i := 0; i < reflected.Len(); i++ {
			if text, ok := reflected.Index(i).Interface().(string); ok {
				out = append(out, text)
			}
		}
		return out
	}
}

func renderEvidenceValue(value any) (string, bool) {
	if values := observedStrings(value); values != nil {
		if len(values) == 0 {
			return "", false
		}
		const maxShown = 4
		count := len(values)
		if count > maxShown {
			values = values[:maxShown]
		}
		for i, item := range values {
			values[i] = sanitize.Remote([]byte(item), 256)
		}
		if count > maxShown {
			values = append(values, fmt.Sprintf("+%d more", count-maxShown))
		}
		return strings.Join(values, ", "), true
	}
	switch value := value.(type) {
	case string:
		return sanitize.Remote([]byte(value), 512), true
	case nil:
		return "", false
	case bool, int, int32, int64, uint, uint32, uint64, float32, float64:
		return fmt.Sprint(value), true
	default:
		return "", false
	}
}

func issuerCommonName(observation any) string {
	data, err := json.Marshal(observation)
	if err != nil {
		return ""
	}
	var value struct {
		Leaf *struct {
			Issuer string `json:"issuer"`
		} `json:"leaf"`
	}
	if json.Unmarshal(data, &value) != nil || value.Leaf == nil {
		return ""
	}
	issuer := value.Leaf.Issuer
	var part strings.Builder
	escaped := false
	for _, char := range issuer + "," {
		if escaped {
			part.WriteRune(char)
			escaped = false
			continue
		}
		if char == '\\' {
			escaped = true
			part.WriteRune(char)
			continue
		}
		if char != ',' {
			part.WriteRune(char)
			continue
		}
		key, name, ok := strings.Cut(strings.TrimSpace(part.String()), "=")
		if ok && strings.EqualFold(strings.TrimSpace(key), "CN") {
			return strings.NewReplacer(`\,`, ",", `\\`, `\`).Replace(strings.TrimSpace(name))
		}
		part.Reset()
	}
	return ""
}

func wrapText(value string, indent, width int) []string {
	words := strings.Fields(value)
	if len(words) == 0 {
		return nil
	}
	available := max(width-indent, 1)
	lines := make([]string, 0, 2)
	line := ""
	for _, word := range words {
		for _, piece := range wrapWord(word, available) {
			pieceWidth := utf8.RuneCountInString(piece)
			if line == "" {
				line = piece
			} else if utf8.RuneCountInString(line)+1+pieceWidth <= available {
				line += " " + piece
			} else {
				lines = append(lines, line)
				line = piece
			}
		}
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

func wrapWord(word string, width int) []string {
	runes := []rune(word)
	var chunks []string
	start, used := 0, 0
	for i := 0; i < len(runes); {
		end := i + 1
		if runes[i] == '\\' && i+1 < len(runes) {
			if runes[i+1] == '\\' {
				end = i + 2
			} else if i+2 < len(runes) && runes[i+1] == 'u' && runes[i+2] == '{' {
				for j := i + 3; j < len(runes); j++ {
					if runes[j] == '}' {
						end = j + 1
						break
					}
				}
			}
		}
		unitWidth := end - i
		if used > 0 && used+unitWidth > width {
			chunks = append(chunks, string(runes[start:i]))
			start, used = i, 0
		}
		if unitWidth > width {
			if used > 0 {
				chunks = append(chunks, string(runes[start:i]))
			}
			chunks = append(chunks, string(runes[i:end]))
			start, used = end, 0
			i = end
			continue
		}
		used += unitWidth
		i = end
	}
	if used > 0 {
		chunks = append(chunks, string(runes[start:]))
	}
	return chunks
}

func quoteRemote(value string) string {
	value = strings.ReplaceAll(value, `"`, `\"`)
	return `"` + value + `"`
}
