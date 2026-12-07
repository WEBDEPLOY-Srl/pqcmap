// SPDX-License-Identifier: Apache-2.0

package catalog

var gnupgKeysCheck = check(CheckGnuPGKeys, "GnuPG key algorithms", []int{1, 3, 4},
	spec(ReasonGnuPGKeysPQCompositeMLKEM1024, "Encryption composite with ML-KEM-1024", Pass, AnchorCNSA20, Pass, AnchorCNSA20),
	notes(spec(ReasonGnuPGKeysPQCompositeMLKEM768, "Encryption composite with ML-KEM-768", Pass, AnchorValsorda, Warn, AnchorCNSA20), "", "CNSA 2.0 specifies ML-KEM-1024; this composite uses ML-KEM-768"),
	spec(ReasonGnuPGKeysPQCompositeMLDSA87, "Signing composite with ML-DSA-87", Pass, AnchorCNSA20, Pass, AnchorCNSA20),
	notes(spec(ReasonGnuPGKeysPQCompositeMLDSA65Or44, "Signing composite with ML-DSA-65 or ML-DSA-44", Pass, AnchorValsorda, Warn, AnchorCNSA20), "", "CNSA 2.0 specifies ML-DSA-87; this composite uses ML-DSA-65 or ML-DSA-44"),
	spec(ReasonGnuPGKeysPQCompositeUnknown, "Algorithm or composite the mapping does not know", Error, AnchorUnset, Error, AnchorUnset),
	notes(spec(ReasonGnuPGKeysRSA3072OrMore, "RSA key with at least 3072 bits", Pass, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 permits RSA at 3072 bits; CNSA 2.0 specifies ML-KEM-1024 and ML-DSA-87"),
	notes(spec(ReasonGnuPGKeysRSABelow3072, "RSA key below 3072 bits", Warn, AnchorAdvisory3, Fail, AnchorCNSA10), "", "CNSA 1.0 specifies a 3072-bit RSA minimum; this key is smaller"),
	notes(spec(ReasonGnuPGKeysP384, "ECC key on NIST P-384", Pass, AnchorCNSA10, Warn, AnchorCNSA10), "", "CNSA 1.0 specifies P-384; CNSA 2.0 specifies ML-KEM-1024 and ML-DSA-87"),
	notes(spec(ReasonGnuPGKeysP521, "ECC key on NIST P-521", Pass, AnchorAdvisory1, Warn, AnchorAdvisory1), "", "PP-26-4956 action 1 does not flag P-521; CNSA 1.0 Table II specifies P-384 only"),
	notes(spec(ReasonGnuPGKeysCurve25519, "Ed25519 or Curve25519 key", Warn, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags curves other than P-384/P-521, including Ed25519 and Curve25519"),
	notes(spec(ReasonGnuPGKeysP256, "ECC key on NIST P-256", Warn, AnchorAdvisory1, Fail, AnchorAdvisory1), "", "PP-26-4956 action 1 flags curves other than P-384/P-521, including P-256"),
	spec(ReasonGnuPGKeysDSAOrElgamal, "DSA or Elgamal key", Fail, AnchorLocalPolicy, Fail, AnchorCNSA10),
	spec(ReasonGnuPGKeysNoExpiry, "Key has no expiry date", Info, AnchorUnset, Info, AnchorUnset),
)

func init() {
	// The keyring location depends on the effective user, so the detection
	// data names no files; the audit selects the euid's own home itself.
	Register(Tool{ID: ToolGnuPGKeyring, Name: "GnuPG keyring", Kind: KindLocal,
		Checks: []Check{gnupgKeysCheck},
		Detection: Detection{
			Scheme:   AuditScheme(ToolGnuPGKeyring),
			STARTTLS: UpgradeNone,
			Packages: []string{"gnupg"},
			Binaries: []string{"gpg"},
		}})
}
