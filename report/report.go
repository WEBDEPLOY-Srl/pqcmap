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

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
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
}
type Target struct {
	ID           string          `json:"id"`
	Tool         catalog.ToolID  `json:"tool"`
	Address      string          `json:"address"`
	Name         string          `json:"name"`
	Host         *string         `json:"host"`
	Verdict      catalog.Outcome `json:"verdict"`
	Findings     []Finding       `json:"findings"`
	Observations Observations    `json:"observations"`
	Errors       []Error         `json:"errors"`
	DurationMS   int64           `json:"durationMs"`
}
type Report struct {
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
		if _, e := fmt.Fprintf(w, "%s  %s", id, strings.ToUpper(string(t.Verdict))); e != nil {
			return e
		}
		if name != "" && !strings.EqualFold(name, addressHost(t.Address)) {
			if _, e := fmt.Fprintf(w, "  %s", name); e != nil {
				return e
			}
		}
		if _, e := io.WriteString(w, "\n"); e != nil {
			return e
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
			if _, e := fmt.Fprintf(w, "  %s  %s  %s%s\n", f.Outcome, f.Reason, f.Title, annotation.summarySuffix); e != nil {
				return e
			}
			detail := observedText(f.Reason, f.Title, f.Observed, t.Observations)
			if annotation.detail != "" {
				if detail != "" {
					detail += "; "
				}
				detail += annotation.detail
			}
			if detail != "" {
				indent := 2 + len(string(f.Outcome)) + 2 + len(string(f.Reason)) + 2
				prefix := strings.Repeat(" ", indent)
				for _, line := range wrapText(detail, indent, 100) {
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
	_, spec, ok := catalog.ReasonByCode(string(finding.Reason))
	if !ok || (finding.Outcome != catalog.Warn && finding.Outcome != catalog.Fail) {
		return annotation{}
	}
	other := catalog.Pragmatic
	if profile == catalog.Pragmatic {
		other = catalog.CNSA
	}
	currentOutcome, otherOutcome := spec.Outcomes[profile], spec.Outcomes[other]
	if currentOutcome == otherOutcome {
		return annotation{}
	}
	if profileStrictness(currentOutcome) <= profileStrictness(otherOutcome) {
		return annotation{summarySuffix: fmt.Sprintf(" [%s: %s]", other, otherOutcome)}
	}
	note, anchor := spec.Notes[profile], spec.Anchors[profile]
	if note == "" || anchor == "" {
		return annotation{}
	}
	return annotation{detail: string(anchor) + ": " + sanitize.Remote([]byte(note), 256)}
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
				parts = append(parts, "issuer CN: "+sanitize.Remote([]byte(value), 256))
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
	keep := func(value string) bool { return true }
	switch reason {
	case "ssh.kex.mlkem_hybrid_offered":
		keep = func(value string) bool { return strings.Contains(strings.ToLower(value), "mlkem768") }
	case "ssh.kex.mlkem1024_p384_offered":
		keep = func(value string) bool { return strings.Contains(strings.ToLower(value), "mlkem1024") }
	case "ssh.kex.sntrup_only_pq_offered":
		keep = func(value string) bool { return strings.Contains(value, "sntrup") }
	case "ssh.kex.weak_curve_kex_offered":
		keep = func(value string) bool {
			return value == "curve25519-sha256" || value == "curve25519-sha256@libssh.org" || value == "ecdh-sha2-nistp256"
		}
	case "ssh.kex.ecdh_p384_offered":
		keep = func(value string) bool { return value == "ecdh-sha2-nistp384" }
	case "ssh.kex.ecdh_p521_offered":
		keep = func(value string) bool { return value == "ecdh-sha2-nistp521" }
	case "ssh.kex.ffdh_3072_or_more_offered":
		keep = func(value string) bool {
			return value == "diffie-hellman-group15-sha512" || value == "diffie-hellman-group16-sha512" || value == "diffie-hellman-group17-sha512" || value == "diffie-hellman-group18-sha512"
		}
	case "ssh.kex.dh_gex_offered":
		keep = func(value string) bool { return value == "diffie-hellman-group-exchange-sha256" }
	case "ssh.kex.weak_kex_offered":
		keep = func(value string) bool {
			return strings.Contains(value, "-sha1") || value == "diffie-hellman-group14-sha256"
		}
	case "ssh.hostkeys.mldsa_hybrid_offered":
		keep = func(value string) bool { return strings.Contains(strings.ToLower(value), "mldsa") }
	case "ssh.hostkeys.ecdsa_p256_offered":
		keep = func(value string) bool { return strings.Contains(value, "ecdsa-sha2-nistp256") }
	case "ssh.hostkeys.ecdsa_p384_offered":
		keep = func(value string) bool { return strings.Contains(value, "ecdsa-sha2-nistp384") }
	case "ssh.hostkeys.ecdsa_p521_offered":
		keep = func(value string) bool { return strings.Contains(value, "ecdsa-sha2-nistp521") }
	case "ssh.hostkeys.ed25519_offered":
		keep = func(value string) bool { return strings.Contains(value, "ed25519") }
	case "ssh.hostkeys.rsa_offered":
		keep = func(value string) bool { return strings.Contains(value, "rsa") }
	case "ssh.hostkeys.dsa_offered":
		keep = func(value string) bool { return value == "ssh-dss" }
	}
	filtered := make([]string, 0, len(values))
	for _, value := range values {
		if keep(value) {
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
	available := width - indent
	lines := make([]string, 0, 2)
	line := words[0]
	for _, word := range words[1:] {
		if len([]rune(line))+1+len([]rune(word)) <= available {
			line += " " + word
			continue
		}
		lines = append(lines, line)
		line = word
	}
	lines = append(lines, line)
	return lines
}
