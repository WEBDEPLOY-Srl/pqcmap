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

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	sshchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/ssh"
	tlschecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/tls"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
)

// BoundObserved caps each finding's serialized evidence at 4 KiB.
func BoundObserved(observed map[string]any) map[string]any {
	data, err := json.Marshal(observed)
	if err != nil {
		return map[string]any{string(UncheckedTruncated): true}
	}
	if len(data) <= 4096 {
		return observed
	}
	digest := sha256.Sum256(data)
	return map[string]any{string(UncheckedTruncated): true, string(catalog.EvidenceSHA256): fmt.Sprintf("%x", digest), string(catalog.EvidenceOriginalBytes): len(data)}
}

type ReportSchemaVersion string
type ScannerName string

const (
	ReportSchemaV1 ReportSchemaVersion = "pqcmap-report/v1"
	ScannerPQCMap  ScannerName         = "pqcmap"
)

type Scanner struct {
	Name           ScannerName `json:"name"`
	Version        string      `json:"version"`
	Commit         string      `json:"commit"`
	CatalogVersion string      `json:"catalogVersion"`
}
type Summary struct {
	Targets int `json:"targets"`
	Pass    int `json:"pass"`
	Warn    int `json:"warn"`
	Fail    int `json:"fail"`
	Error   int `json:"error"`
}
type Error struct {
	Stage   codes.ErrorStage `json:"stage"`
	Code    codes.ErrorCode  `json:"code"`
	Message string           `json:"message"`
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
	STARTTLS *StartTLSObservation `json:"starttls,omitempty"`
}

type StartTLSObservation struct {
	Greeting        string    `json:"greeting"`
	EHLOExtensions  *[]string `json:"ehloExtensions,omitempty"`
	Capabilities    *[]string `json:"capabilities,omitempty"`
	STARTTLSOffered bool      `json:"starttlsOffered"`
	TLS             any       `json:"tls"`
}

// NewSMTPStartTLSObservation preserves empty EHLO extension arrays for schema validation.
func NewSMTPStartTLSObservation(greeting string, extensions []string, offered bool, tls any) *StartTLSObservation {
	if extensions == nil {
		extensions = []string{}
	}
	return &StartTLSObservation{Greeting: greeting, EHLOExtensions: &extensions, STARTTLSOffered: offered, TLS: tls}
}

// NewIMAPStartTLSObservation preserves empty capability arrays for schema validation.
func NewIMAPStartTLSObservation(greeting string, capabilities []string, offered bool, tls any) *StartTLSObservation {
	if capabilities == nil {
		capabilities = []string{}
	}
	return &StartTLSObservation{Greeting: greeting, Capabilities: &capabilities, STARTTLSOffered: offered, TLS: tls}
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
type ObservedResult string
type targetCountUnit string
type findingDisplayLabel string

const (
	ModeScan         Mode      = "scan"
	ModeCheck        Mode      = "check"
	ModeDiscover     Mode      = "discover"
	PrivilegeDefault Privilege = "default"
	PrivilegeRoot    Privilege = "root"
)

const (
	TargetCountTarget  targetCountUnit = "target"
	TargetCountTargets targetCountUnit = "targets"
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
	IdentifiedTLS        SocketIdentified = "tls"
	IdentifiedSSH        SocketIdentified = "ssh"
	IdentifiedSMTP       SocketIdentified = "smtp"
	IdentifiedIMAP       SocketIdentified = "imap"
	IdentifiedPOP3       SocketIdentified = "pop3"
	IdentifiedLDAP       SocketIdentified = "ldap"
	IdentifiedPostgreSQL SocketIdentified = "postgresql"
	IdentifiedMySQL      SocketIdentified = "mysql"
	IdentifiedQUIC       SocketIdentified = "quic"
	IdentifiedUnknown    SocketIdentified = "unknown"
	IdentifiedSkipped    SocketIdentified = "skipped"
	IdentifiedExcluded   SocketIdentified = "excluded"
)

// SocketIdentifiedValues is the report-v1 catalog of socket-identification values.
var SocketIdentifiedValues = []SocketIdentified{
	IdentifiedTLS, IdentifiedSSH, IdentifiedSMTP, IdentifiedIMAP,
	IdentifiedPOP3, IdentifiedLDAP, IdentifiedPostgreSQL, IdentifiedMySQL, IdentifiedQUIC, IdentifiedUnknown, IdentifiedSkipped, IdentifiedExcluded,
}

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

// SoftwareSourceValues is the report-v1 catalog of software-source values.
var SoftwareSourceValues = []SoftwareSource{SoftwareSourceDPKG, SoftwareSourcePacman}

const (
	NameSourceFlag            NameSource = "flag"
	NameSourceCaddyfile       NameSource = "caddyfile"
	NameSourceCaddyJSON       NameSource = "caddy-json"
	NameSourceNginx           NameSource = "nginx"
	NameSourcePostfix         NameSource = "postfix"
	NameSourceCertificateSANs NameSource = "certificate-sans"
	NameSourceHostname        NameSource = "hostname"
)

// NameSourceValues is the report-v1 catalog of name-source values.
var NameSourceValues = []NameSource{
	NameSourceFlag, NameSourceCaddyfile, NameSourceCaddyJSON, NameSourceNginx,
	NameSourcePostfix, NameSourceCertificateSANs, NameSourceHostname,
}

const (
	ObservedUnknown  ObservedResult = "unknown"
	ObservedAccepted ObservedResult = "accepted"
	ObservedRejected ObservedResult = "rejected"
)

const findingDisplayLabelSignature findingDisplayLabel = "signature"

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
	UncheckedChangedDuringWalk         UncheckedReason = "changed_during_walk"
	UncheckedNotRegularFile            UncheckedReason = "not_regular_file"
	UncheckedForeignKeyring            UncheckedReason = "foreign_keyring"
	UncheckedTruncated                 UncheckedReason = "truncated"
	UncheckedDKIMSelectorUnknown       UncheckedReason = "dkim_selector_unknown"
	UncheckedValueUnresolved           UncheckedReason = "value_unresolved"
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
	Path     string         `json:"path"`
	Tool     catalog.ToolID `json:"tool"`
	Readable bool           `json:"readable"`
	Resolved string         `json:"resolved,omitempty"`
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
	Mode          Mode                `json:"mode,omitempty"`
	Privilege     Privilege           `json:"privilege,omitempty"`
	Inventory     *Inventory          `json:"inventory,omitempty"`
	Unchecked     []Unchecked         `json:"unchecked,omitempty"`
	Coverage      *Coverage           `json:"coverage,omitempty"`
	SchemaVersion ReportSchemaVersion `json:"schemaVersion"`
	Scanner       Scanner             `json:"scanner"`
	Profile       catalog.Profile     `json:"profile"`
	GeneratedAt   time.Time           `json:"generatedAt"`
	Targets       []Target            `json:"targets"`
	Summary       Summary             `json:"summary"`
}

func New(profile catalog.Profile, version, commit string) Report {
	return Report{SchemaVersion: ReportSchemaV1, Scanner: Scanner{Name: ScannerPQCMap, Version: version, Commit: commit, CatalogVersion: catalog.CatalogVersion}, Profile: profile, GeneratedAt: time.Now().UTC(), Targets: []Target{}}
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
		if t.Host != nil {
			header += "  host=" + sanitize.Remote([]byte(*t.Host), 256)
		}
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
	if err := r.writeTextSections(w); err != nil {
		return err
	}
	if showHint {
		if _, err := io.WriteString(w, "Run \"pqcmap explain <reason>\" for what it means and how to fix it.\n"); err != nil {
			return err
		}
	}
	targetLabel := TargetCountTargets
	if r.Summary.Targets == 1 {
		targetLabel = TargetCountTarget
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
	_, spec, ok := catalog.ReasonByCode(finding.Reason)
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

var evidenceKeysByReason = map[catalog.Reason][]catalog.EvidenceKey{
	catalog.ReasonTLSGroupsDefaultHybridCNSA:           {catalog.EvidenceSelectedGroup},
	catalog.ReasonTLSGroupsDefaultHybrid:               {catalog.EvidenceSelectedGroup},
	catalog.ReasonTLSGroupsDefaultClassicalPQAvailable: {catalog.EvidenceSelectedGroup, catalog.EvidenceHybridsAcceptedAlone},
	catalog.ReasonTLSGroupsDefaultClassicalNoPQ:        {catalog.EvidenceSelectedGroup},
	catalog.ReasonTLSGroupsClassicalAcceptedAlone:      {catalog.EvidenceClassicalAcceptedAlone},
	catalog.ReasonTLSGroupsP384AcceptedAlone:           {catalog.EvidenceClassicalAcceptedAlone},
	catalog.ReasonTLSGroupsP521AcceptedAlone:           {catalog.EvidenceClassicalAcceptedAlone},
	catalog.ReasonTLSGroupsNoInterimFallback:           {catalog.EvidenceInterimResults},
	catalog.ReasonTLSGroupsPQOnly:                      {catalog.EvidenceRejectedAlone},
	catalog.ReasonTLSGroupsInconclusive:                {catalog.EvidenceInconclusive},
	catalog.ReasonQUICV1Accepted:                       {catalog.EvidenceUnverified, catalog.EvidenceSelectedGroup},
	catalog.ReasonQUICRetryRequired:                    {catalog.EvidenceUnverified, catalog.EvidenceSelectedGroup},
	catalog.ReasonQUICVersionNegotiation:               {catalog.EvidenceUnverified, catalog.EvidenceVersions},
	catalog.ReasonQUICInconclusive:                     {catalog.EvidenceUnverified, catalog.EvidenceCapHits, catalog.EvidenceErrorCode},
	catalog.ReasonTLSVersionsTls13Only:                 {},
	catalog.ReasonTLSVersionsTls12Accepted:             {},
	catalog.ReasonTLSVersionsTls13Unsupported:          {catalog.EvidenceBaselineVersion},
	catalog.ReasonTLSVersionsInconclusive:              {catalog.EvidenceErrorCode},
	catalog.ReasonSTARTTLSOfferedYes:                   {catalog.EvidenceSTARTTLSOffered},
	catalog.ReasonSTARTTLSOfferedNo:                    {catalog.EvidenceSTARTTLSOffered},
	catalog.ReasonSTARTTLSOfferedInconclusive:          {catalog.EvidenceSTARTTLSOffered},
	catalog.ReasonTLSCertificateKeyMLDSA87:             {catalog.EvidenceKeyAlgorithm, catalog.EvidenceIssuerCommonName},
	catalog.ReasonTLSCertificateKeyMLDSA44Or65:         {catalog.EvidenceKeyAlgorithm, catalog.EvidenceIssuerCommonName},
	catalog.ReasonTLSCertificateKeyRSA3072OrMore:       {catalog.EvidenceKeyAlgorithm, catalog.EvidenceIssuerCommonName},
	catalog.ReasonTLSCertificateKeyP384:                {catalog.EvidenceKeyAlgorithm, catalog.EvidenceIssuerCommonName},
	catalog.ReasonTLSCertificateKeyP521:                {catalog.EvidenceKeyAlgorithm, catalog.EvidenceIssuerCommonName},
	catalog.ReasonTLSCertificateKeyP256:                {catalog.EvidenceKeyAlgorithm, catalog.EvidenceIssuerCommonName},
	catalog.ReasonTLSCertificateKeyOtherEcdsa:          {catalog.EvidenceKeyAlgorithm, catalog.EvidenceIssuerCommonName},
	catalog.ReasonTLSCertificateKeyEd25519:             {catalog.EvidenceKeyAlgorithm, catalog.EvidenceIssuerCommonName},
	catalog.ReasonTLSCertificateKeyDsa:                 {catalog.EvidenceKeyAlgorithm, catalog.EvidenceIssuerCommonName},
	catalog.ReasonTLSCertificateKeyRSA2048To3071:       {catalog.EvidenceKeyAlgorithm, catalog.EvidenceIssuerCommonName},
	catalog.ReasonTLSCertificateKeyRSABelow2048:        {catalog.EvidenceKeyAlgorithm, catalog.EvidenceIssuerCommonName},
	catalog.ReasonTLSCertificateSignatureSHA1:          {catalog.EvidenceSignatureAlgorithm},
	catalog.ReasonTLSCertificateSignatureMD:            {catalog.EvidenceSignatureAlgorithm},
	catalog.ReasonTLSCertificateChainBelowLeaf:         {catalog.EvidenceChainKeyAlgorithms},
	catalog.ReasonSSHKEXMlkemHybridOffered:             {catalog.EvidenceKEXOffered},
	catalog.ReasonSSHKEXMlkem1024P384Offered:           {catalog.EvidenceKEXOffered},
	catalog.ReasonSSHKEXSntrupOnlyPQOffered:            {catalog.EvidenceKEXOffered},
	catalog.ReasonSSHKEXNoPQKEXOffered:                 {catalog.EvidenceKEXOffered},
	catalog.ReasonSSHKEXWeakCurveKEXOffered:            {catalog.EvidenceKEXOffered},
	catalog.ReasonSSHKEXECDHP384Offered:                {catalog.EvidenceKEXOffered},
	catalog.ReasonSSHKEXECDHP521Offered:                {catalog.EvidenceKEXOffered},
	catalog.ReasonSSHKEXFFDH3072OrMoreOffered:          {catalog.EvidenceKEXOffered},
	catalog.ReasonSSHKEXDHGexOffered:                   {catalog.EvidenceKEXOffered},
	catalog.ReasonSSHKEXWeakKEXOffered:                 {catalog.EvidenceKEXOffered},
	catalog.ReasonSSHHostkeysMLDSAHybridOffered:        {catalog.EvidenceHostKeysOffered},
	catalog.ReasonSSHHostkeysNoPQHostkeyOffered:        {catalog.EvidenceHostKeysOffered},
	catalog.ReasonSSHHostkeysEcdsaP256Offered:          {catalog.EvidenceHostKeysOffered},
	catalog.ReasonSSHHostkeysEcdsaP384Offered:          {catalog.EvidenceHostKeysOffered},
	catalog.ReasonSSHHostkeysEcdsaP521Offered:          {catalog.EvidenceHostKeysOffered},
	catalog.ReasonSSHHostkeysEd25519Offered:            {catalog.EvidenceHostKeysOffered},
	catalog.ReasonSSHHostkeysRSAOffered:                {catalog.EvidenceHostKeysOffered},
	catalog.ReasonSSHHostkeysDsaOffered:                {catalog.EvidenceHostKeysOffered},
	catalog.ReasonSSHVersionOpenSSH106OrLater:          {catalog.EvidenceBanner},
	catalog.ReasonSSHVersionOpenSSH99To105:             {catalog.EvidenceBanner},
	catalog.ReasonSSHVersionOpenSSHBelow99:             {catalog.EvidenceBanner},
	catalog.ReasonSSHVersionNotOpenSSHOrHidden:         {catalog.EvidenceBanner},
	catalog.ReasonDNSSECMLDSA44:                        {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSFlags, catalog.EvidenceDNSKeyTags, catalog.EvidenceDNSRSABits},
	catalog.ReasonDNSSECECDSAP384:                      {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSFlags, catalog.EvidenceDNSKeyTags, catalog.EvidenceDNSRSABits},
	catalog.ReasonDNSSECRSA3072:                        {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSFlags, catalog.EvidenceDNSKeyTags, catalog.EvidenceDNSRSABits},
	catalog.ReasonDNSSECRSA2048:                        {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSFlags, catalog.EvidenceDNSKeyTags, catalog.EvidenceDNSRSABits},
	catalog.ReasonDNSSECRSASmall:                       {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSFlags, catalog.EvidenceDNSKeyTags, catalog.EvidenceDNSRSABits},
	catalog.ReasonDNSSECECDSAP256:                      {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSFlags, catalog.EvidenceDNSKeyTags, catalog.EvidenceDNSRSABits},
	catalog.ReasonDNSSECEdDSA:                          {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSFlags, catalog.EvidenceDNSKeyTags, catalog.EvidenceDNSRSABits},
	catalog.ReasonDNSSECOld:                            {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSFlags, catalog.EvidenceDNSKeyTags, catalog.EvidenceDNSRSABits},
	catalog.ReasonDNSSECGostSM2:                        {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSFlags, catalog.EvidenceDNSKeyTags, catalog.EvidenceDNSRSABits},
	catalog.ReasonDNSSECUnknown:                        {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSFlags, catalog.EvidenceDNSKeyTags, catalog.EvidenceDNSRSABits},
	catalog.ReasonDNSSECNotRecommended:                 {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSKeyTags},
	catalog.ReasonDNSSECMAY:                            {catalog.EvidenceDNSAlgorithm, catalog.EvidenceDNSKeyTags},
	catalog.ReasonDS_SHA1:                              {catalog.EvidenceDNSDigestType, catalog.EvidenceDNSKeyTag},
	catalog.ReasonDS_SHA256:                            {catalog.EvidenceDNSDigestType, catalog.EvidenceDNSKeyTag},
	catalog.ReasonDS_SHA384:                            {catalog.EvidenceDNSDigestType, catalog.EvidenceDNSKeyTag},
	catalog.ReasonDS_GOST94:                            {catalog.EvidenceDNSDigestType, catalog.EvidenceDNSKeyTag},
	catalog.ReasonDS_GOSTSM3:                           {catalog.EvidenceDNSDigestType, catalog.EvidenceDNSKeyTag},
	catalog.ReasonDS_Unknown:                           {catalog.EvidenceDNSDigestType, catalog.EvidenceDNSKeyTag},
	catalog.ReasonDS_Missing:                           {catalog.EvidenceDNSApex},
	catalog.ReasonZoneUnsigned:                         {catalog.EvidenceDNSApex},
	catalog.ReasonZoneDSWithoutKey:                     {catalog.EvidenceDNSApex},
	catalog.ReasonZoneInconclusive:                     {catalog.EvidenceDNSInconclusive},
	catalog.ReasonDKIMRSA3072:                          {catalog.EvidenceDKIMEncoding, catalog.EvidenceDKIMRSABits},
	catalog.ReasonDKIMRSA2048:                          {catalog.EvidenceDKIMEncoding, catalog.EvidenceDKIMRSABits},
	catalog.ReasonDKIMRSASmall:                         {catalog.EvidenceDKIMEncoding, catalog.EvidenceDKIMRSABits},
	catalog.ReasonDKIMEd25519:                          {catalog.EvidenceDKIMEncoding, catalog.EvidenceDKIMRSABits},
	catalog.ReasonDKIMUnknown:                          {catalog.EvidenceDKIMEncoding, catalog.EvidenceDKIMRSABits},
	catalog.ReasonDKIMSHA1:                             {catalog.EvidenceDKIMHashAlgorithms},
	catalog.ReasonDKIMRevoked:                          {catalog.EvidenceDKIMRevoked},
	catalog.ReasonDKIMTesting:                          {catalog.EvidenceDKIMFlags},
	catalog.ReasonDKIMMissing:                          {catalog.EvidenceDKIMRecordCount},
	catalog.ReasonDKIMMultiple:                         {catalog.EvidenceDKIMRecordCount},
	catalog.ReasonDKIMInvalid:                          {catalog.EvidenceDKIMInvalid},
}

func observedText(reason catalog.Reason, summary string, observed map[string]any, observations Observations) string {
	keys, known := evidenceKeysByReason[reason]
	if !known {
		return ""
	}
	parts := make([]string, 0, len(keys))
	for _, key := range keys {
		if key == catalog.EvidenceInterimResults {
			if value := interimResults(observed); value != "" {
				parts = append(parts, value)
			}
			continue
		}
		if key == catalog.EvidenceIssuerCommonName {
			if value := issuerCommonName(observations.TLS); value != "" {
				parts = append(parts, "issuer CN: "+quoteRemote(value))
			}
			continue
		}
		value, ok := observed[string(key)]
		if !ok {
			continue
		}
		label := evidenceLabel(key)
		if key == catalog.EvidenceKEXOffered || key == catalog.EvidenceHostKeysOffered {
			value = relevantOffered(reason, observedStrings(value))
		}
		if key == catalog.EvidenceClassicalAcceptedAlone {
			value = relevantClassical(reason, observedStrings(value))
		}
		if key == catalog.EvidenceRejectedAlone {
			value = relevantRejected(reason, observedStrings(value))
		}
		if key == catalog.EvidenceKeyAlgorithm {
			algorithm, ok := value.(string)
			if !ok || strings.EqualFold(strings.TrimPrefix(summary, "Leaf uses "), algorithm) {
				continue
			}
		}
		if key == catalog.EvidenceBanner {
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

func evidenceLabel(key catalog.EvidenceKey) string {
	switch key {
	case catalog.EvidenceSelectedGroup:
		return "selected"
	case catalog.EvidenceClassicalAcceptedAlone:
		return "accepted alone"
	case catalog.EvidenceHybridsAcceptedAlone:
		return "hybrids accepted alone"
	case catalog.EvidenceRejectedAlone:
		return "rejected alone"
	case catalog.EvidenceKeyAlgorithm:
		return "leaf key"
	case catalog.EvidenceSignatureAlgorithm:
		return string(findingDisplayLabelSignature)
	case catalog.EvidenceChainKeyAlgorithms:
		return "chain keys"
	case catalog.EvidenceKEXOffered, catalog.EvidenceHostKeysOffered:
		return "offered"
	case catalog.EvidenceBaselineVersion:
		return "observed version"
	case catalog.EvidenceErrorCode:
		return "probe error"
	case catalog.EvidenceInconclusive:
		return string(catalog.EvidenceInconclusive)
	case catalog.EvidenceBanner:
		return string(catalog.EvidenceBanner)
	case catalog.EvidenceDNSAlgorithm:
		return "DNSSEC algorithm"
	case catalog.EvidenceDNSFlags:
		return "DNSKEY flags"
	case catalog.EvidenceDNSKeyTags:
		return "DNSKEY tags"
	case catalog.EvidenceDNSRSABits, catalog.EvidenceDKIMRSABits:
		return "RSA bits"
	case catalog.EvidenceDNSDigestType:
		return "DS digest type"
	case catalog.EvidenceDNSKeyTag:
		return "DS key tag"
	case catalog.EvidenceDNSApex:
		return "zone apex"
	case catalog.EvidenceDNSInconclusive:
		return "DNS inconclusive"
	case catalog.EvidenceDKIMEncoding:
		return "DKIM key encoding"
	case catalog.EvidenceDKIMRecordCount:
		return "DKIM record count"
	case catalog.EvidenceDKIMInvalid:
		return "DKIM invalid"
	case catalog.EvidenceDKIMHashAlgorithms:
		return "DKIM hash algorithms"
	case catalog.EvidenceDKIMFlags:
		return "DKIM flags"
	case catalog.EvidenceDKIMRevoked:
		return "DKIM revoked"
	default:
		return string(key)
	}
}

func relevantClassical(reason catalog.Reason, values []string) []string {
	switch reason {
	case catalog.ReasonTLSGroupsClassicalAcceptedAlone:
		filtered := make([]string, 0, 2)
		for _, value := range values {
			if tlschecks.IsWeakClassicalGroup(value) {
				filtered = append(filtered, value)
			}
		}
		return filtered
	case catalog.ReasonTLSGroupsP384AcceptedAlone:
		return keepNames(values, "P-384")
	case catalog.ReasonTLSGroupsP521AcceptedAlone:
		return keepNames(values, "P-521")
	default:
		return values
	}
}

func relevantRejected(reason catalog.Reason, values []string) []string {
	switch reason {
	case catalog.ReasonTLSGroupsPQOnly:
		return keepNames(values, "X25519", "P-256", "P-384", "P-521")
	default:
		return values
	}
}

func relevantOffered(reason catalog.Reason, values []string) []string {
	filtered := make([]string, 0, len(values))
	for _, value := range values {
		match := true
		if strings.HasPrefix(string(reason), string(catalog.ReasonGroupSSHKEX)) {
			match = sshchecks.KEXMatches(reason, value)
		} else if strings.HasPrefix(string(reason), string(catalog.ReasonGroupSSHHostkeys)) {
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
	rejected := observedStrings(observed[string(catalog.EvidenceRejectedAlone)])
	accepted := observedStrings(observed[string(catalog.EvidenceClassicalAcceptedAlone)])
	values := make([]string, 0, 2)
	for _, name := range []string{"P-384", "P-521"} {
		result := ObservedUnknown
		if containsName(rejected, name) {
			result = ObservedRejected
		} else if containsName(accepted, name) {
			result = ObservedAccepted
		}
		values = append(values, name+": "+string(result))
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
	case bool, int, int8, int16, int32, int64, uint, uint8, uint16, uint32, uint64, float32, float64:
		return fmt.Sprint(value), true
	default:
		reflected := reflect.ValueOf(value)
		if !reflected.IsValid() || (reflected.Kind() != reflect.Slice && reflected.Kind() != reflect.Array) || reflected.Len() == 0 {
			return "", false
		}
		switch reflected.Type().Elem().Kind() {
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64, reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Float32, reflect.Float64:
		default:
			return "", false
		}
		const maxShown = 4
		count := reflected.Len()
		limit := count
		if limit > maxShown {
			limit = maxShown
		}
		items := make([]string, limit, limit+1)
		for i := 0; i < limit; i++ {
			items[i] = fmt.Sprint(reflected.Index(i).Interface())
		}
		if count > maxShown {
			items = append(items, fmt.Sprintf("+%d more", count-maxShown))
		}
		return strings.Join(items, ", "), true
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
