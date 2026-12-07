// SPDX-License-Identifier: Apache-2.0

package catalog

import "sort"

type ToolID string
type CheckID string
type Reason string
type Profile string
type Outcome string
type Anchor string
type Kind string
type Observations map[ObservationKey]any

const (
	Pragmatic      Profile = "pragmatic"
	CNSA           Profile = "cnsa"
	Pass           Outcome = "pass"
	Warn           Outcome = "warn"
	Fail           Outcome = "fail"
	Info           Outcome = "info"
	Skipped        Outcome = "skipped"
	Error          Outcome = "error"
	KindTLS        Kind    = "tls"
	KindSSH        Kind    = "ssh"
	KindSTARTTLS   Kind    = "starttls"
	KindLocal      Kind    = "local"
	KindDNS        Kind    = "dns"
	CatalogVersion         = "2026.12.1"
)

type ReasonSpec struct {
	Code     Reason              `json:"code"`
	Summary  string              `json:"summary"`
	Outcomes map[Profile]Outcome `json:"outcomes"`
	Anchors  map[Profile]Anchor  `json:"anchors"`
	Notes    map[Profile]string  `json:"notes,omitempty"`
}
type Check struct {
	ID       CheckID                      `json:"id"`
	Title    string                       `json:"title"`
	Advisory []int                        `json:"advisory"`
	Reasons  []ReasonSpec                 `json:"reasons"`
	Run      func(Observations) []Finding `json:"-"`
}
type Tool struct {
	ID                ToolID             `json:"id"`
	Detection         Detection          `json:"detection"`
	Name              string             `json:"name"`
	Kind              Kind               `json:"kind"`
	Checks            []Check            `json:"checks"`
	Closes            []CoverageProtocol `json:"closes,omitempty"`
	SupportedProtocol SupportedProtocol  `json:"-"`
}
type Finding struct {
	Check    CheckID        `json:"check"`
	Reason   Reason         `json:"reason"`
	Observed map[string]any `json:"observed"`
}
type Registry struct {
	Tools    []Tool     `json:"tools"`
	Coverage []Coverage `json:"coverage"`
}

func spec(code Reason, summary string, po Outcome, pa Anchor, co Outcome, ca Anchor) ReasonSpec {
	r := ReasonSpec{Code: code, Summary: summary, Outcomes: map[Profile]Outcome{Pragmatic: po, CNSA: co}, Anchors: map[Profile]Anchor{}}
	if pa != "" {
		r.Anchors[Pragmatic] = pa
	}
	if ca != "" {
		r.Anchors[CNSA] = ca
	}
	return r
}
func notes(r ReasonSpec, pragmatic, cnsa string) ReasonSpec {
	if pragmatic != "" || cnsa != "" {
		r.Notes = map[Profile]string{}
		if pragmatic != "" {
			r.Notes[Pragmatic] = pragmatic
		}
		if cnsa != "" {
			r.Notes[CNSA] = cnsa
		}
	}
	return r
}
func check(id CheckID, title string, actions []int, rows ...ReasonSpec) Check {
	return Check{ID: id, Title: title, Advisory: actions, Reasons: rows}
}

var tlsGroups = check(CheckTLSGroups, "TLS key exchange groups", []int{1, 2, 6},
	spec(ReasonTLSGroupsDefaultHybridCNSA, "CNSA-grade hybrid selected", Pass, AnchorCNSA20, Pass, AnchorCNSA20),
	notes(spec(ReasonTLSGroupsDefaultHybrid, "Post-quantum hybrid selected", Pass, AnchorValsorda, Warn, AnchorCNSA20), "", "CNSA 2.0 specifies ML-KEM-1024; the selected hybrid uses ML-KEM-768"),
	notes(spec(ReasonTLSGroupsDefaultClassicalPQAvailable, "Classical group selected while a hybrid is accepted", Warn, AnchorAdvisory5, Fail, AnchorAdvisory2), "", "PP-26-4956 action 2: enable PQC where available; server selected classical although a hybrid is accepted"),
	spec(ReasonTLSGroupsDefaultClassicalNoPQ, "Classical group selected and no hybrid accepted", Fail, AnchorAdvisory2, Fail, AnchorAdvisory2),
	notes(spec(ReasonTLSGroupsClassicalAcceptedAlone, "X25519 or P-256 accepted alone", Warn, AnchorAdvisory2, Fail, AnchorAdvisory2), "", "PP-26-4956 action 2: remove weaker curves; X25519 and P-256 are not CNSA-approved"),
	spec(ReasonTLSGroupsP384AcceptedAlone, "P-384 accepted alone", Info, AnchorCNSA10, Info, AnchorCNSA10),
	notes(spec(ReasonTLSGroupsP521AcceptedAlone, "P-521 accepted alone", Info, AnchorAdvisory1, Warn, AnchorAdvisory1), "", "PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only"),
	notes(spec(ReasonTLSGroupsNoInterimFallback, "P-384 and P-521 both rejected alone", Info, AnchorLocalPolicy, Warn, AnchorCNSA10), "", "CNSA 1.0 Table II specifies P-384; P-384 and P-521 both rejected alone"),
	spec(ReasonTLSGroupsPQOnly, "All classical groups rejected alone", Pass, AnchorAdvisory2, Pass, AnchorAdvisory2),
	spec(ReasonTLSGroupsInconclusive, "At least one group probe inconclusive", Error, AnchorUnset, Error, AnchorUnset),
)
var tlsVersions = check(CheckTLSVersions, "TLS protocol versions", []int{2, 5},
	spec(ReasonTLSVersionsTls13Only, "TLS 1.3 supported and TLS 1.2 rejected", Pass, AnchorAdvisory2, Pass, AnchorAdvisory2),
	spec(ReasonTLSVersionsTls12Accepted, "TLS 1.2 accepted", Warn, AnchorAdvisory2, Warn, AnchorCNSA10),
	spec(ReasonTLSVersionsTls13Unsupported, "TLS 1.3 unsupported", Fail, AnchorAdvisory2, Fail, AnchorAdvisory2),
	spec(ReasonTLSVersionsInconclusive, "TLS version probe inconclusive", Error, AnchorUnset, Error, AnchorUnset),
)
var tlsCert = check(CheckTLSCertificate, "TLS certificate keys", []int{3, 4},
	spec(ReasonTLSCertificateKeyMLDSA87, "Leaf uses ML-DSA-87", Pass, AnchorCNSA20, Pass, AnchorCNSA20),
	notes(spec(ReasonTLSCertificateKeyMLDSA44Or65, "Leaf uses ML-DSA-44 or ML-DSA-65", Pass, AnchorValsorda, Warn, AnchorCNSA20), "", "CNSA 2.0 requires ML-DSA-87"),
	notes(spec(ReasonTLSCertificateKeyRSA3072OrMore, "Leaf uses RSA with at least 3072 bits", Pass, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-DSA-87"),
	notes(spec(ReasonTLSCertificateKeyP384, "Leaf uses ECDSA P-384", Pass, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87"),
	notes(spec(ReasonTLSCertificateKeyP521, "Leaf uses ECDSA P-521", Pass, AnchorAdvisory1, Warn, AnchorAdvisory1), "", "PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only"),
	notes(spec(ReasonTLSCertificateKeyP256, "Leaf uses ECDSA P-256", Warn, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256"),
	spec(ReasonTLSCertificateKeyOtherEcdsa, "Leaf uses an ECDSA curve other than P-256, P-384, or P-521", Fail, AnchorAdvisory1, Fail, AnchorAdvisory1),
	notes(spec(ReasonTLSCertificateKeyEd25519, "Leaf uses Ed25519", Warn, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags EdDSA, including Ed25519"),
	spec(ReasonTLSCertificateKeyDsa, "Leaf uses DSA", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10),
	notes(spec(ReasonTLSCertificateKeyRSA2048To3071, "Leaf uses RSA with 2048 through 3071 bits", Warn, AnchorAdvisory3, Fail, AnchorCNSA10), "", "CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller"),
	spec(ReasonTLSCertificateKeyRSABelow2048, "Leaf uses RSA below 2048 bits", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10),
	spec(ReasonTLSCertificateSignatureSHA1, "Leaf signature uses SHA-1", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10),
	spec(ReasonTLSCertificateSignatureMD, "Leaf signature uses MD5", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10),
	spec(ReasonTLSCertificateChainBelowLeaf, "Certificate chain key weaker than leaf", Info, AnchorUnset, Info, AnchorUnset),
)
var sshKex = check(CheckSSHKEX, "SSH key exchange algorithms", []int{1, 2, 6},
	notes(spec(ReasonSSHKEXMlkemHybridOffered, "ML-KEM hybrid key exchange offered", Pass, AnchorValsorda, Warn, AnchorCNSA20), "", "CNSA 2.0 specifies ML-KEM-1024; offered hybrid uses ML-KEM-768"),
	spec(ReasonSSHKEXMlkem1024P384Offered, "ML-KEM-1024/P-384 key exchange offered", Pass, AnchorCNSA20, Pass, AnchorCNSA20),
	notes(spec(ReasonSSHKEXSntrupOnlyPQOffered, "sntrup is the only post-quantum key exchange offered", Warn, AnchorLocalPolicy, Fail, AnchorCNSA20), "", "CNSA 2.0 specifies ML-KEM-1024; sntrup is not a CNSA 2.0 algorithm"),
	spec(ReasonSSHKEXNoPQKEXOffered, "No post-quantum key exchange offered", Fail, AnchorAdvisory2, Fail, AnchorAdvisory2),
	notes(spec(ReasonSSHKEXWeakCurveKEXOffered, "Curves flagged by the advisory offered", Info, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags curves other than P-384/P-521"),
	notes(spec(ReasonSSHKEXECDHP384Offered, "ECDH P-384 offered", Info, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-KEM-1024"),
	notes(spec(ReasonSSHKEXECDHP521Offered, "ECDH P-521 offered", Info, AnchorAdvisory1, Warn, AnchorAdvisory1), "", "PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only"),
	notes(spec(ReasonSSHKEXFFDH3072OrMoreOffered, "Finite-field DH with 3072 or more bits offered", Info, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 permits 3072-bit DH; CNSA 2.0 specifies ML-KEM-1024"),
	notes(spec(ReasonSSHKEXDHGexOffered, "DH group exchange offered; modulus not observed", Warn, AnchorLocalPolicy, Fail, AnchorLocalPolicy), "", "Local policy: cannot confirm CNSA 1.0 3072-bit DH minimum"),
	spec(ReasonSSHKEXWeakKEXOffered, "Weak or SHA-1 key exchange offered", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10),
)
var sshHost = check(CheckSSHHostkeys, "SSH host key algorithms", []int{3, 4},
	notes(spec(ReasonSSHHostkeysMLDSAHybridOffered, "ML-DSA hybrid host key offered", Pass, AnchorValsorda, Warn, AnchorCNSA20), "", "CNSA 2.0 specifies ML-DSA-87; offered hybrid uses ML-DSA-44"),
	notes(spec(ReasonSSHHostkeysNoPQHostkeyOffered, "No post-quantum host key offered", Warn, AnchorValsorda, Fail, AnchorCNSA20), "", "CNSA 2.0 requires ML-DSA-87"),
	notes(spec(ReasonSSHHostkeysEcdsaP256Offered, "ECDSA P-256 host key offered", Warn, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags P-256 host keys"),
	notes(spec(ReasonSSHHostkeysEcdsaP384Offered, "ECDSA P-384 host key offered", Info, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-DSA-87"),
	notes(spec(ReasonSSHHostkeysEcdsaP521Offered, "ECDSA P-521 host key offered", Info, AnchorAdvisory1, Warn, AnchorAdvisory1), "", "PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only"),
	notes(spec(ReasonSSHHostkeysEd25519Offered, "Ed25519 host key offered", Info, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags EdDSA host keys, including Ed25519"),
	spec(ReasonSSHHostkeysRSAOffered, "RSA host key offered; size unobserved", Info, AnchorUnset, Info, AnchorUnset),
	spec(ReasonSSHHostkeysDsaOffered, "DSA host key offered", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10),
)
var sshVersion = check(CheckSSHVersion, "SSH server version banner", []int{5},
	spec(ReasonSSHVersionOpenSSH106OrLater, "OpenSSH banner indicates version 10.6 or later", Info, AnchorAdvisory5, Info, AnchorAdvisory5),
	spec(ReasonSSHVersionOpenSSH99To105, "OpenSSH banner indicates version 9.9 through 10.5", Info, AnchorAdvisory5, Info, AnchorAdvisory5),
	spec(ReasonSSHVersionOpenSSHBelow99, "OpenSSH banner indicates version below 9.9", Info, AnchorAdvisory5, Info, AnchorAdvisory5),
	spec(ReasonSSHVersionNotOpenSSHOrHidden, "Banner is not a recognized OpenSSH version", Info, AnchorUnset, Info, AnchorUnset),
)

// Default contains catalog metadata. Import package checks to bind the Run functions;
// importing catalog alone keeps the registry metadata-only.
var Default = Registry{Coverage: CoverageRows}
var registeredTools = map[ToolID]bool{}
var registeredSupportedProtocols = map[ToolID]SupportedProtocol{}

func Register(tool Tool) {
	if _, err := ParseToolID(string(tool.ID)); err != nil {
		panic(err)
	}
	for _, protocol := range tool.Closes {
		if _, err := ParseCoverageProtocol(string(protocol)); err != nil {
			panic(err)
		}
	}
	if tool.SupportedProtocol != "" {
		if !supportedProtocolIdentifier(string(tool.SupportedProtocol)) || tool.Kind == KindLocal {
			panic("invalid supported protocol registration for tool: " + string(tool.ID))
		}
	}
	if registeredTools[tool.ID] {
		panic("duplicate tool id: " + string(tool.ID))
	}
	registeredTools[tool.ID] = true
	Default.Tools = append(Default.Tools, tool)
	if tool.SupportedProtocol != "" {
		registeredSupportedProtocols[tool.ID] = tool.SupportedProtocol
	}
	Default.Coverage = OpenGaps()
}

// NetworkToolForPortHint finds a registered network tool declaring a port and
// transport hint.
func NetworkToolForPortHint(tools []Tool, port int, protocol NetworkProtocol) (Tool, bool) {
	for _, tool := range tools {
		if tool.Kind == KindLocal || tool.Detection.Scheme == SchemeUnset {
			continue
		}
		for _, hint := range tool.Detection.Ports {
			if hint.Port == port && hint.Proto == protocol {
				return tool, true
			}
		}
	}
	return Tool{}, false
}
func init() {
	Register(Tool{ID: ToolTLS, Name: "TLS", Kind: KindTLS, SupportedProtocol: SupportedTLS, Checks: []Check{tlsGroups, tlsVersions, tlsCert}, Closes: []CoverageProtocol{ProtocolLDAPS, ProtocolDNSOverTLS, ProtocolMQTTTLS}, Detection: Detection{
		Scheme: SchemeTLS,
		Ports: []PortHint{
			{Port: 443, Proto: NetworkTCP, Hint: "https"}, {Port: 465, Proto: NetworkTCP, Hint: "smtps"},
			{Port: 993, Proto: NetworkTCP, Hint: "imaps"}, {Port: 995, Proto: NetworkTCP, Hint: "pop3s"},
			{Port: 8443, Proto: NetworkTCP, Hint: "https-alt"},
			{Port: 636, Proto: NetworkTCP, Hint: string(ProtocolLDAPS)}, {Port: 853, Proto: NetworkTCP, Hint: string(ProtocolDNSOverTLS)},
			{Port: 8883, Proto: NetworkTCP, Hint: string(ProtocolMQTTTLS)},
		},
		TLS:      true,
		STARTTLS: UpgradeNone,
		// The nginx package and binary share their name with the nginx coverage source.
		Packages: []string{"openssl", "caddy", string(SourceNginx)},
		Binaries: []string{"caddy", string(SourceNginx)},
	}})
	Register(Tool{ID: ToolSSH, Name: "SSH", Kind: KindSSH, SupportedProtocol: SupportedSSH, Checks: []Check{sshKex, sshHost, sshVersion}, Detection: Detection{
		Scheme:   SchemeSSH,
		Ports:    []PortHint{{Port: 22, Proto: NetworkTCP, Hint: string(SchemeSSH)}, {Port: 2222, Proto: NetworkTCP, Hint: "ssh-alt"}},
		Banners:  []string{"SSH-"},
		STARTTLS: UpgradeNone,
		Packages: []string{"openssh-server", "openssh"},
		Binaries: []string{"sshd"},
	}})
}

func AllReasons() map[Reason]ReasonSpec {
	out := map[Reason]ReasonSpec{}
	for _, t := range Default.Tools {
		for _, c := range t.Checks {
			for _, r := range c.Reasons {
				out[r.Code] = r
			}
		}
	}
	return out
}
func CheckByID(id CheckID) (Check, bool) {
	for _, t := range Default.Tools {
		for _, c := range t.Checks {
			if c.ID == id {
				return c, true
			}
		}
	}
	return Check{}, false
}
func ReasonByCode(code Reason) (Check, ReasonSpec, bool) {
	for _, t := range Default.Tools {
		for _, c := range t.Checks {
			for _, r := range c.Reasons {
				if r.Code == code {
					return c, r, true
				}
			}
		}
	}
	return Check{}, ReasonSpec{}, false
}
func ReasonFor(tool ToolID, code Reason) (ReasonSpec, bool) {
	for _, t := range Default.Tools {
		if t.ID == tool {
			for _, c := range t.Checks {
				for _, r := range c.Reasons {
					if r.Code == code {
						return r, true
					}
				}
			}
		}
	}
	return ReasonSpec{}, false
}
func SortedTools() []Tool {
	out := append([]Tool(nil), Default.Tools...)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}
func BindRunner(id CheckID, run func(Observations) []Finding) {
	for ti := range Default.Tools {
		for ci := range Default.Tools[ti].Checks {
			if Default.Tools[ti].Checks[ci].ID == id {
				Default.Tools[ti].Checks[ci].Run = run
				return
			}
		}
	}
}
