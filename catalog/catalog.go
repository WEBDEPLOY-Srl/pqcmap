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
type Observations map[string]any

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
	CatalogVersion         = "2026.12"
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
	ID     ToolID  `json:"id"`
	Name   string  `json:"name"`
	Kind   Kind    `json:"kind"`
	Checks []Check `json:"checks"`
}
type Finding struct {
	Check    CheckID        `json:"check"`
	Reason   Reason         `json:"reason"`
	Observed map[string]any `json:"observed"`
}
type Registry struct {
	Tools []Tool `json:"tools"`
}

func spec(code, summary, po, pa, co, ca string) ReasonSpec {
	r := ReasonSpec{Code: Reason(code), Summary: summary, Outcomes: map[Profile]Outcome{Pragmatic: Outcome(po), CNSA: Outcome(co)}, Anchors: map[Profile]Anchor{}}
	if pa != "" {
		r.Anchors[Pragmatic] = Anchor(pa)
	}
	if ca != "" {
		r.Anchors[CNSA] = Anchor(ca)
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
func check(id, title string, actions []int, rows ...ReasonSpec) Check {
	return Check{ID: CheckID(id), Title: title, Advisory: actions, Reasons: rows}
}

var tlsGroups = check("tls.groups", "TLS key exchange groups", []int{1, 2, 6},
	spec("tls.groups.default_hybrid_cnsa", "CNSA-grade hybrid selected", "pass", "cnsa-2.0", "pass", "cnsa-2.0"),
	notes(spec("tls.groups.default_hybrid", "Post-quantum hybrid selected", "pass", "valsorda", "warn", "cnsa-2.0"), "pragmatic target accepts ML-KEM-768 hybrids", "ML-KEM-768 is not the CNSA 2.0 parameter"),
	notes(spec("tls.groups.default_classical_pq_available", "Classical group selected while a hybrid is accepted", "warn", "advisory-5", "fail", "advisory-2"), "pragmatic profile warns on classical preference", "CNSA 2.0 requires an approved hybrid selection"),
	spec("tls.groups.default_classical_no_pq", "Classical group selected and no hybrid accepted", "fail", "advisory-2", "fail", "advisory-2"),
	notes(spec("tls.groups.classical_accepted_alone", "X25519 or P-256 accepted alone", "warn", "advisory-2", "fail", "advisory-2"), "pragmatic profile warns on classical fallback", "CNSA profile prohibits X25519 and P-256"),
	spec("tls.groups.p384_accepted_alone", "P-384 accepted alone", "info", "cnsa-1.0", "info", "cnsa-1.0"),
	notes(spec("tls.groups.p521_accepted_alone", "P-521 accepted alone", "info", "advisory-1", "warn", "advisory-1"), "pragmatic profile records P-521 as inventory", "advisory flags P-521; CNSA 1.0 Table II names P-384 only"),
	notes(spec("tls.groups.no_interim_fallback", "P-384 and P-521 both rejected alone", "info", "local-policy", "warn", "cnsa-1.0"), "pragmatic profile has no interim-path warning", "CNSA 1.0 interim path expects P-384 or P-521"),
	spec("tls.groups.pq_only", "All classical groups rejected alone", "pass", "advisory-2", "pass", "advisory-2"),
	spec("tls.groups.inconclusive", "At least one group probe inconclusive", "error", "", "error", ""),
)
var tlsVersions = check("tls.versions", "TLS protocol versions", []int{2, 5},
	spec("tls.versions.tls13_only", "TLS 1.3 supported and TLS 1.2 rejected", "pass", "advisory-2", "pass", "advisory-2"),
	spec("tls.versions.tls12_accepted", "TLS 1.2 accepted", "warn", "advisory-2", "warn", "cnsa-1.0"),
	spec("tls.versions.tls13_unsupported", "TLS 1.3 unsupported", "fail", "advisory-2", "fail", "advisory-2"),
	spec("tls.versions.inconclusive", "TLS version probe inconclusive", "error", "", "error", ""),
)
var tlsCert = check("tls.certificate", "TLS certificate keys", []int{3, 4},
	spec("tls.certificate.key_mldsa_87", "Leaf uses ML-DSA-87", "pass", "cnsa-2.0", "pass", "cnsa-2.0"),
	notes(spec("tls.certificate.key_mldsa_44_or_65", "Leaf uses ML-DSA-44 or ML-DSA-65", "pass", "valsorda", "warn", "cnsa-2.0"), "pragmatic target accepts ML-DSA-44 and ML-DSA-65", "CNSA 2.0 target requires ML-DSA-87"),
	notes(spec("tls.certificate.key_rsa_3072_or_more", "Leaf uses RSA with at least 3072 bits", "pass", "cnsa-1.0", "warn", "cnsa-1.0"), "meets pragmatic certificate target", "RSA is CNSA 1.0 interim; CNSA 2.0 target is ML-DSA-87"),
	notes(spec("tls.certificate.key_p384", "Leaf uses ECDSA P-384", "pass", "cnsa-1.0", "warn", "cnsa-1.0"), "meets pragmatic certificate target", "P-384 is CNSA 1.0 interim; CNSA 2.0 target is ML-DSA-87"),
	notes(spec("tls.certificate.key_p521", "Leaf uses ECDSA P-521", "pass", "advisory-1", "warn", "advisory-1"), "meets pragmatic certificate target", "advisory inventory exception; CNSA 1.0 Table II names P-384 only"),
	notes(spec("tls.certificate.key_p256", "Leaf uses ECDSA P-256", "warn", "advisory-1", "fail", "advisory-1"), "pragmatic profile warns on P-256", "CNSA inventory flags P-256"),
	spec("tls.certificate.key_other_ecdsa", "Leaf uses an ECDSA curve other than P-256, P-384, or P-521", "fail", "advisory-1", "fail", "advisory-1"),
	notes(spec("tls.certificate.key_ed25519", "Leaf uses Ed25519", "warn", "advisory-1", "fail", "advisory-1"), "pragmatic profile warns on Ed25519", "CNSA inventory flags Ed25519"),
	spec("tls.certificate.key_dsa", "Leaf uses DSA", "fail", "local-policy", "fail", "cnsa-1.0"),
	notes(spec("tls.certificate.key_rsa_2048_to_3071", "Leaf uses RSA with 2048 through 3071 bits", "warn", "advisory-3", "fail", "cnsa-1.0"), "pragmatic profile warns on RSA below 3072 bits", "CNSA profile flags RSA below its 3072-bit interim minimum"),
	spec("tls.certificate.key_rsa_below_2048", "Leaf uses RSA below 2048 bits", "fail", "local-policy", "fail", "cnsa-1.0"),
	spec("tls.certificate.signature_sha1", "Leaf signature uses SHA-1", "fail", "local-policy", "fail", "cnsa-1.0"),
	spec("tls.certificate.signature_md5", "Leaf signature uses MD5", "fail", "local-policy", "fail", "cnsa-1.0"),
	spec("tls.certificate.chain_below_leaf", "Certificate chain key weaker than leaf", "info", "", "info", ""),
)
var sshKex = check("ssh.kex", "SSH key exchange algorithms", []int{1, 2, 6},
	notes(spec("ssh.kex.mlkem_hybrid_offered", "ML-KEM hybrid key exchange offered", "pass", "valsorda", "warn", "cnsa-2.0"), "pragmatic target accepts ML-KEM-768 hybrids", "ML-KEM-768 is not the CNSA 2.0 parameter"),
	spec("ssh.kex.mlkem1024_p384_offered", "ML-KEM-1024/P-384 key exchange offered", "pass", "cnsa-2.0", "pass", "cnsa-2.0"),
	notes(spec("ssh.kex.sntrup_only_pq_offered", "sntrup is the only post-quantum key exchange offered", "warn", "local-policy", "fail", "cnsa-2.0"), "pragmatic profile accepts sntrup as interim PQ", "sntrup is not a CNSA 2.0 key exchange"),
	spec("ssh.kex.no_pq_kex_offered", "No post-quantum key exchange offered", "fail", "advisory-2", "fail", "advisory-2"),
	notes(spec("ssh.kex.weak_curve_kex_offered", "Curves flagged by the advisory offered", "info", "advisory-1", "fail", "advisory-1"), "pragmatic profile records classical curves as inventory", "CNSA profile prohibits X25519 and P-256"),
	notes(spec("ssh.kex.ecdh_p384_offered", "ECDH P-384 offered", "info", "cnsa-1.0", "warn", "cnsa-1.0"), "pragmatic profile records classical interim evidence", "P-384 is CNSA 1.0 interim; CNSA 2.0 target requires hybrid"),
	notes(spec("ssh.kex.ecdh_p521_offered", "ECDH P-521 offered", "info", "advisory-1", "warn", "advisory-1"), "pragmatic profile records P-521 as inventory", "advisory flags P-521; CNSA 1.0 Table II names P-384 only"),
	notes(spec("ssh.kex.ffdh_3072_or_more_offered", "Finite-field DH with 3072 or more bits offered", "info", "cnsa-1.0", "warn", "cnsa-1.0"), "pragmatic profile records classical interim evidence", "CNSA 1.0 permits 3072-bit DH interim; CNSA 2.0 target requires hybrid"),
	notes(spec("ssh.kex.dh_gex_offered", "DH group exchange offered; modulus not observed", "warn", "local-policy", "fail", "local-policy"), "unobserved modulus warns under pragmatic policy", "unobserved modulus fails closed under CNSA policy"),
	spec("ssh.kex.weak_kex_offered", "Weak or SHA-1 key exchange offered", "fail", "local-policy", "fail", "cnsa-1.0"),
)
var sshHost = check("ssh.hostkeys", "SSH host key algorithms", []int{3, 4},
	notes(spec("ssh.hostkeys.mldsa_hybrid_offered", "ML-DSA hybrid host key offered", "pass", "valsorda", "warn", "cnsa-2.0"), "pragmatic target accepts ML-DSA-44 hybrid host keys", "CNSA 2.0 target requires ML-DSA-87"),
	notes(spec("ssh.hostkeys.no_pq_hostkey_offered", "No post-quantum host key offered", "warn", "valsorda", "fail", "cnsa-2.0"), "pragmatic profile warns on missing PQ host key", "CNSA 2.0 target requires a PQ host key"),
	notes(spec("ssh.hostkeys.ecdsa_p256_offered", "ECDSA P-256 host key offered", "warn", "advisory-1", "fail", "advisory-1"), "pragmatic profile warns on P-256 host keys", "CNSA inventory flags P-256"),
	notes(spec("ssh.hostkeys.ecdsa_p384_offered", "ECDSA P-384 host key offered", "info", "cnsa-1.0", "warn", "cnsa-1.0"), "pragmatic profile records classical interim evidence", "P-384 is CNSA 1.0 interim; CNSA 2.0 target requires PQ host key"),
	notes(spec("ssh.hostkeys.ecdsa_p521_offered", "ECDSA P-521 host key offered", "info", "advisory-1", "warn", "advisory-1"), "pragmatic profile records P-521 as inventory", "advisory flags P-521; CNSA 1.0 Table II names P-384 only"),
	notes(spec("ssh.hostkeys.ed25519_offered", "Ed25519 host key offered", "info", "advisory-1", "fail", "advisory-1"), "pragmatic profile records Ed25519 as inventory", "CNSA inventory flags Ed25519"),
	spec("ssh.hostkeys.rsa_offered", "RSA host key offered; size unobserved", "info", "", "info", ""),
	spec("ssh.hostkeys.dsa_offered", "DSA host key offered", "fail", "local-policy", "fail", "cnsa-1.0"),
)
var sshVersion = check("ssh.version", "SSH server version banner", []int{5},
	spec("ssh.version.openssh_10_6_or_later", "OpenSSH banner indicates version 10.6 or later", "info", "advisory-5", "info", "advisory-5"),
	spec("ssh.version.openssh_9_9_to_10_5", "OpenSSH banner indicates version 9.9 through 10.5", "info", "advisory-5", "info", "advisory-5"),
	spec("ssh.version.openssh_below_9_9", "OpenSSH banner indicates version below 9.9", "info", "advisory-5", "info", "advisory-5"),
	spec("ssh.version.not_openssh_or_hidden", "Banner is not a recognized OpenSSH version", "info", "", "info", ""),
)

// Default contains catalog metadata. Import package checks to bind the Run functions;
// importing catalog alone keeps the registry metadata-only.
var Default = Registry{Tools: []Tool{
	{ID: "tls", Name: "TLS", Kind: KindTLS, Checks: []Check{tlsGroups, tlsVersions, tlsCert}},
	{ID: "ssh", Name: "SSH", Kind: KindSSH, Checks: []Check{sshKex, sshHost, sshVersion}},
}}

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
func CheckByID(id string) (Check, bool) {
	for _, t := range Default.Tools {
		for _, c := range t.Checks {
			if string(c.ID) == id {
				return c, true
			}
		}
	}
	return Check{}, false
}
func ReasonByCode(code string) (Check, ReasonSpec, bool) {
	for _, t := range Default.Tools {
		for _, c := range t.Checks {
			for _, r := range c.Reasons {
				if string(r.Code) == code {
					return c, r, true
				}
			}
		}
	}
	return Check{}, ReasonSpec{}, false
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
