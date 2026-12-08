// SPDX-License-Identifier: Apache-2.0

package catalog

import (
	"fmt"
	"strings"
)

const (
	ToolSSH             ToolID = "ssh"
	ToolTLS             ToolID = "tls"
	ToolSMTPSTARTTLS    ToolID = "smtp-starttls"
	ToolIMAPSTARTTLS    ToolID = "imap-starttls"
	ToolPOP3STARTTLS    ToolID = "pop3-starttls"
	ToolLDAPSTARTTLS    ToolID = "ldap-starttls"
	ToolPGSQLTLS        ToolID = "pgsql-tls"
	ToolMySQLTLS        ToolID = "mysql-tls"
	ToolQUIC            ToolID = "quic"
	ToolSSHDConfig      ToolID = "sshd-config"
	ToolWireGuardConfig ToolID = "wireguard-config"
	ToolCaddyfile       ToolID = "caddyfile"
	ToolGnuPGKeyring    ToolID = "gnupg-keyring"
	ToolX509File        ToolID = "x509-file"
	ToolJWKSFile        ToolID = "jwks-file"
	ToolDNSSECZone      ToolID = "dnssec-zone"
	ToolDKIMRecord      ToolID = "dkim-record"
)

const (
	SupportedTLS          SupportedProtocol = "tls"
	SupportedSSH          SupportedProtocol = "ssh"
	SupportedSMTPSTARTTLS SupportedProtocol = "smtp-starttls"
	SupportedIMAPSTARTTLS SupportedProtocol = "imap-starttls"
	SupportedPOP3STARTTLS SupportedProtocol = "pop3-starttls"
	SupportedLDAPSTARTTLS SupportedProtocol = "ldap-starttls"
	SupportedPGSQLTLS     SupportedProtocol = "pgsql-tls"
	SupportedMySQLTLS     SupportedProtocol = "mysql-tls"
	SupportedQUIC         SupportedProtocol = "quic"
)

const (
	CheckSSHHostkeys     CheckID = "ssh.hostkeys"
	CheckSSHKEX          CheckID = "ssh.kex"
	CheckSSHVersion      CheckID = "ssh.version"
	CheckDNSSECKeys      CheckID = "dnssec.keys"
	CheckDNSSECDS        CheckID = "dnssec.ds"
	CheckDNSSECZone      CheckID = "dnssec.zone"
	CheckDKIMKey         CheckID = "dkim.key"
	CheckDKIMRecord      CheckID = "dkim.record"
	CheckQUICTransport   CheckID = "quic.transport"
	CheckTLSCertificate  CheckID = "tls.certificate"
	CheckTLSGroups       CheckID = "tls.groups"
	CheckTLSVersions     CheckID = "tls.versions"
	CheckSTARTTLSOffered CheckID = "starttls.offered"
)

const (
	ReasonTLSGroupsDefaultHybridCNSA           Reason = "tls.groups.default_hybrid_cnsa"
	ReasonTLSGroupsDefaultHybrid               Reason = "tls.groups.default_hybrid"
	ReasonTLSGroupsDefaultClassicalPQAvailable Reason = "tls.groups.default_classical_pq_available"
	ReasonTLSGroupsDefaultClassicalNoPQ        Reason = "tls.groups.default_classical_no_pq"
	ReasonTLSGroupsClassicalAcceptedAlone      Reason = "tls.groups.classical_accepted_alone"
	ReasonTLSGroupsP384AcceptedAlone           Reason = "tls.groups.p384_accepted_alone"
	ReasonTLSGroupsP521AcceptedAlone           Reason = "tls.groups.p521_accepted_alone"
	ReasonTLSGroupsNoInterimFallback           Reason = "tls.groups.no_interim_fallback"
	ReasonTLSGroupsPQOnly                      Reason = "tls.groups.pq_only"
	ReasonTLSGroupsInconclusive                Reason = "tls.groups.inconclusive"
	ReasonTLSVersionsTls13Only                 Reason = "tls.versions.tls13_only"
	ReasonTLSVersionsTls12Accepted             Reason = "tls.versions.tls12_accepted"
	ReasonTLSVersionsTls13Unsupported          Reason = "tls.versions.tls13_unsupported"
	ReasonTLSVersionsInconclusive              Reason = "tls.versions.inconclusive"
	ReasonSTARTTLSOfferedYes                   Reason = "starttls.offered.yes"
	ReasonSTARTTLSOfferedNo                    Reason = "starttls.offered.no"
	ReasonSTARTTLSOfferedInconclusive          Reason = "starttls.offered.inconclusive"
	ReasonTLSCertificateKeyMLDSA87             Reason = "tls.certificate.key_mldsa_87"
	ReasonTLSCertificateKeyMLDSA44Or65         Reason = "tls.certificate.key_mldsa_44_or_65"
	ReasonTLSCertificateKeyRSA3072OrMore       Reason = "tls.certificate.key_rsa_3072_or_more"
	ReasonTLSCertificateKeyP384                Reason = "tls.certificate.key_p384"
	ReasonTLSCertificateKeyP521                Reason = "tls.certificate.key_p521"
	ReasonTLSCertificateKeyP256                Reason = "tls.certificate.key_p256"
	ReasonTLSCertificateKeyOtherEcdsa          Reason = "tls.certificate.key_other_ecdsa"
	ReasonTLSCertificateKeyEd25519             Reason = "tls.certificate.key_ed25519"
	ReasonTLSCertificateKeyDsa                 Reason = "tls.certificate.key_dsa"
	ReasonTLSCertificateKeyRSA2048To3071       Reason = "tls.certificate.key_rsa_2048_to_3071"
	ReasonTLSCertificateKeyRSABelow2048        Reason = "tls.certificate.key_rsa_below_2048"
	ReasonTLSCertificateSignatureSHA1          Reason = "tls.certificate.signature_sha1"
	ReasonTLSCertificateSignatureMD            Reason = "tls.certificate.signature_md5"
	ReasonTLSCertificateChainBelowLeaf         Reason = "tls.certificate.chain_below_leaf"
	ReasonSSHKEXMlkemHybridOffered             Reason = "ssh.kex.mlkem_hybrid_offered"
	ReasonSSHKEXMlkem1024P384Offered           Reason = "ssh.kex.mlkem1024_p384_offered"
	ReasonSSHKEXSntrupOnlyPQOffered            Reason = "ssh.kex.sntrup_only_pq_offered"
	ReasonSSHKEXNoPQKEXOffered                 Reason = "ssh.kex.no_pq_kex_offered"
	ReasonSSHKEXWeakCurveKEXOffered            Reason = "ssh.kex.weak_curve_kex_offered"
	ReasonSSHKEXECDHP384Offered                Reason = "ssh.kex.ecdh_p384_offered"
	ReasonSSHKEXECDHP521Offered                Reason = "ssh.kex.ecdh_p521_offered"
	ReasonSSHKEXFFDH3072OrMoreOffered          Reason = "ssh.kex.ffdh_3072_or_more_offered"
	ReasonSSHKEXDHGexOffered                   Reason = "ssh.kex.dh_gex_offered"
	ReasonSSHKEXWeakKEXOffered                 Reason = "ssh.kex.weak_kex_offered"
	ReasonSSHHostkeysMLDSAHybridOffered        Reason = "ssh.hostkeys.mldsa_hybrid_offered"
	ReasonSSHHostkeysNoPQHostkeyOffered        Reason = "ssh.hostkeys.no_pq_hostkey_offered"
	ReasonSSHHostkeysEcdsaP256Offered          Reason = "ssh.hostkeys.ecdsa_p256_offered"
	ReasonSSHHostkeysEcdsaP384Offered          Reason = "ssh.hostkeys.ecdsa_p384_offered"
	ReasonSSHHostkeysEcdsaP521Offered          Reason = "ssh.hostkeys.ecdsa_p521_offered"
	ReasonSSHHostkeysEd25519Offered            Reason = "ssh.hostkeys.ed25519_offered"
	ReasonSSHHostkeysRSAOffered                Reason = "ssh.hostkeys.rsa_offered"
	ReasonSSHHostkeysDsaOffered                Reason = "ssh.hostkeys.dsa_offered"
	ReasonSSHVersionOpenSSH106OrLater          Reason = "ssh.version.openssh_10_6_or_later"
	ReasonSSHVersionOpenSSH99To105             Reason = "ssh.version.openssh_9_9_to_10_5"
	ReasonSSHVersionOpenSSHBelow99             Reason = "ssh.version.openssh_below_9_9"
	ReasonSSHVersionNotOpenSSHOrHidden         Reason = "ssh.version.not_openssh_or_hidden"
	ReasonDNSSECMLDSA44                        Reason = "dnssec.keys.mldsa44"
	ReasonDNSSECECDSAP384                      Reason = "dnssec.keys.ecdsa_p384"
	ReasonDNSSECRSA3072                        Reason = "dnssec.keys.rsa_3072_or_more"
	ReasonDNSSECRSA2048                        Reason = "dnssec.keys.rsa_2048_to_3071"
	ReasonDNSSECRSASmall                       Reason = "dnssec.keys.rsa_below_2048"
	ReasonDNSSECECDSAP256                      Reason = "dnssec.keys.ecdsa_p256"
	ReasonDNSSECEdDSA                          Reason = "dnssec.keys.eddsa"
	ReasonDNSSECOld                            Reason = "dnssec.keys.sha1_md5_dsa_or_gost94"
	ReasonDNSSECGostSM2                        Reason = "dnssec.keys.gost12_or_sm2"
	ReasonDNSSECUnknown                        Reason = "dnssec.keys.unknown_algorithm"
	ReasonDNSSECNotRecommended                 Reason = "dnssec.keys.iana_signing_not_recommended"
	ReasonDNSSECMAY                            Reason = "dnssec.keys.iana_signing_may"
	ReasonDS_SHA1                              Reason = "dnssec.ds.digest_sha1"
	ReasonDS_SHA256                            Reason = "dnssec.ds.digest_sha256"
	ReasonDS_SHA384                            Reason = "dnssec.ds.digest_sha384"
	ReasonDS_GOST94                            Reason = "dnssec.ds.digest_gost94"
	ReasonDS_GOSTSM3                           Reason = "dnssec.ds.digest_gost12_or_sm3"
	ReasonDS_Unknown                           Reason = "dnssec.ds.digest_unknown"
	ReasonDS_Missing                           Reason = "dnssec.ds.missing"
	ReasonZoneUnsigned                         Reason = "dnssec.zone.unsigned"
	ReasonZoneDSWithoutKey                     Reason = "dnssec.zone.ds_without_dnskey"
	ReasonZoneInconclusive                     Reason = "dnssec.zone.inconclusive"
	ReasonDKIMRSA3072                          Reason = "dkim.key.rsa_3072_or_more"
	ReasonDKIMRSA2048                          Reason = "dkim.key.rsa_2048_to_3071"
	ReasonDKIMRSASmall                         Reason = "dkim.key.rsa_below_2048"
	ReasonDKIMEd25519                          Reason = "dkim.key.ed25519"
	ReasonDKIMUnknown                          Reason = "dkim.key.unknown_type"
	ReasonDKIMSHA1                             Reason = "dkim.record.sha1_permitted"
	ReasonDKIMRevoked                          Reason = "dkim.record.revoked"
	ReasonDKIMTesting                          Reason = "dkim.record.testing"
	ReasonDKIMMissing                          Reason = "dkim.record.missing"
	ReasonDKIMMultiple                         Reason = "dkim.record.multiple"
	ReasonDKIMInvalid                          Reason = "dkim.record.invalid"
	ReasonQUICV1Accepted                       Reason = "quic.transport.v1_accepted"
	ReasonQUICRetryRequired                    Reason = "quic.transport.retry_required"
	ReasonQUICVersionNegotiation               Reason = "quic.transport.version_negotiation"
	ReasonQUICInconclusive                     Reason = "quic.transport.inconclusive"
)

const (
	AnchorUnset       Anchor = ""
	AnchorAdvisory1   Anchor = "advisory-1"
	AnchorAdvisory2   Anchor = "advisory-2"
	AnchorAdvisory3   Anchor = "advisory-3"
	AnchorAdvisory4   Anchor = "advisory-4"
	AnchorAdvisory5   Anchor = "advisory-5"
	AnchorAdvisory6   Anchor = "advisory-6"
	AnchorCNSA10      Anchor = "cnsa-1.0"
	AnchorCNSA20      Anchor = "cnsa-2.0"
	AnchorIANADNSSEC  Anchor = "iana-dnssec"
	AnchorLocalPolicy Anchor = "local-policy"
	AnchorValsorda    Anchor = "valsorda"
)

// ToolIDs is the canonical tool order; the network-tool subsequence orders
// the derived supported-protocol list.
var ToolIDs = []ToolID{ToolTLS, ToolSSH, ToolSMTPSTARTTLS, ToolIMAPSTARTTLS, ToolPOP3STARTTLS, ToolLDAPSTARTTLS, ToolPGSQLTLS, ToolMySQLTLS, ToolQUIC, ToolSSHDConfig, ToolWireGuardConfig, ToolCaddyfile, ToolGnuPGKeyring, ToolX509File, ToolJWKSFile, ToolDNSSECZone, ToolDKIMRecord}

var CheckIDs = []CheckID{CheckSSHHostkeys, CheckSSHKEX, CheckSSHVersion, CheckTLSCertificate, CheckTLSGroups, CheckTLSVersions, CheckSTARTTLSOffered, CheckDNSSECKeys, CheckDNSSECDS, CheckDNSSECZone, CheckDKIMKey, CheckDKIMRecord, CheckQUICTransport}

var ReasonCodes = []Reason{ReasonTLSGroupsDefaultHybridCNSA, ReasonTLSGroupsDefaultHybrid, ReasonTLSGroupsDefaultClassicalPQAvailable, ReasonTLSGroupsDefaultClassicalNoPQ, ReasonTLSGroupsClassicalAcceptedAlone, ReasonTLSGroupsP384AcceptedAlone, ReasonTLSGroupsP521AcceptedAlone, ReasonTLSGroupsNoInterimFallback, ReasonTLSGroupsPQOnly, ReasonTLSGroupsInconclusive, ReasonTLSVersionsTls13Only, ReasonTLSVersionsTls12Accepted, ReasonTLSVersionsTls13Unsupported, ReasonTLSVersionsInconclusive, ReasonSTARTTLSOfferedYes, ReasonSTARTTLSOfferedNo, ReasonSTARTTLSOfferedInconclusive, ReasonTLSCertificateKeyMLDSA87, ReasonTLSCertificateKeyMLDSA44Or65, ReasonTLSCertificateKeyRSA3072OrMore, ReasonTLSCertificateKeyP384, ReasonTLSCertificateKeyP521, ReasonTLSCertificateKeyP256, ReasonTLSCertificateKeyOtherEcdsa, ReasonTLSCertificateKeyEd25519, ReasonTLSCertificateKeyDsa, ReasonTLSCertificateKeyRSA2048To3071, ReasonTLSCertificateKeyRSABelow2048, ReasonTLSCertificateSignatureSHA1, ReasonTLSCertificateSignatureMD, ReasonTLSCertificateChainBelowLeaf, ReasonSSHKEXMlkemHybridOffered, ReasonSSHKEXMlkem1024P384Offered, ReasonSSHKEXSntrupOnlyPQOffered, ReasonSSHKEXNoPQKEXOffered, ReasonSSHKEXWeakCurveKEXOffered, ReasonSSHKEXECDHP384Offered, ReasonSSHKEXECDHP521Offered, ReasonSSHKEXFFDH3072OrMoreOffered, ReasonSSHKEXDHGexOffered, ReasonSSHKEXWeakKEXOffered, ReasonSSHHostkeysMLDSAHybridOffered, ReasonSSHHostkeysNoPQHostkeyOffered, ReasonSSHHostkeysEcdsaP256Offered, ReasonSSHHostkeysEcdsaP384Offered, ReasonSSHHostkeysEcdsaP521Offered, ReasonSSHHostkeysEd25519Offered, ReasonSSHHostkeysRSAOffered, ReasonSSHHostkeysDsaOffered, ReasonSSHVersionOpenSSH106OrLater, ReasonSSHVersionOpenSSH99To105, ReasonSSHVersionOpenSSHBelow99, ReasonSSHVersionNotOpenSSHOrHidden, ReasonQUICV1Accepted, ReasonQUICRetryRequired, ReasonQUICVersionNegotiation, ReasonQUICInconclusive}

type Scheme string
type ReasonGroup string
type EvidenceKey string
type PortHintLabel string
type AnchorPrefix string

const AnchorPrefixAdvisory AnchorPrefix = "advisory-"

func ParseAnchorPrefix(raw string) (AnchorPrefix, error) {
	value := AnchorPrefix(raw)
	if value == AnchorPrefixAdvisory {
		return value, nil
	}
	return "", fmt.Errorf("unknown anchor prefix %q", raw)
}
func (value *AnchorPrefix) UnmarshalText(data []byte) error {
	parsed, err := ParseAnchorPrefix(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

const (
	ReasonGroupSSHKEX      ReasonGroup = "ssh.kex."
	ReasonGroupSSHHostkeys ReasonGroup = "ssh.hostkeys."
)

func ParseReasonGroup(raw string) (ReasonGroup, error) {
	value := ReasonGroup(raw)
	switch value {
	case ReasonGroupSSHKEX, ReasonGroupSSHHostkeys:
		return value, nil
	default:
		return "", fmt.Errorf("unknown reason group %q", raw)
	}
}
func (value *ReasonGroup) UnmarshalText(data []byte) error {
	parsed, err := ParseReasonGroup(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

const (
	EvidenceBanner                  EvidenceKey = "banner"
	EvidenceBaselineVersion         EvidenceKey = "baselineVersion"
	EvidenceChainKeyAlgorithms      EvidenceKey = "chainKeyAlgorithms"
	EvidenceClassicalAcceptedAlone  EvidenceKey = "classicalAcceptedAlone"
	EvidenceErrorCode               EvidenceKey = "errorCode"
	EvidenceGroup                   EvidenceKey = "group"
	EvidenceHostKeysOffered         EvidenceKey = "hostKeysOffered"
	EvidenceHybridsAcceptedAlone    EvidenceKey = "hybridsAcceptedAlone"
	EvidenceInconclusive            EvidenceKey = "inconclusive"
	EvidenceInformational           EvidenceKey = "informational"
	EvidenceInterimResults          EvidenceKey = "interimResults"
	EvidenceIssuer                  EvidenceKey = "issuer"
	EvidenceIssuerCommonName        EvidenceKey = "issuerCommonName"
	EvidenceKEXOffered              EvidenceKey = "kexOffered"
	EvidenceKeyAlgorithm            EvidenceKey = "keyAlgorithm"
	EvidenceLeaf                    EvidenceKey = "leaf"
	EvidenceModulusObserved         EvidenceKey = "modulusObserved"
	EvidenceOriginalBytes           EvidenceKey = "originalBytes"
	EvidenceProbes                  EvidenceKey = "probes"
	EvidenceRejectedAlone           EvidenceKey = "rejectedAlone"
	EvidenceRemote                  EvidenceKey = "remote"
	EvidenceRSASizeObserved         EvidenceKey = "rsaSizeObserved"
	EvidenceSelectedGroup           EvidenceKey = "selectedGroup"
	EvidenceSelectionNote           EvidenceKey = "selectionNote"
	EvidenceServerOrder             EvidenceKey = "serverOrder"
	EvidenceSHA256                  EvidenceKey = "sha256"
	EvidenceSignatureAlgorithm      EvidenceKey = "signatureAlgorithm"
	EvidenceSTARTTLSOffered         EvidenceKey = "starttlsOffered"
	EvidenceLDAPResultCode          EvidenceKey = "ldapResultCode"
	EvidenceTLS12                   EvidenceKey = "tls12"
	EvidenceTruncated               EvidenceKey = "truncated"
	EvidenceVerifiedWithSystemRoots EvidenceKey = "verifiedWithSystemRoots"
	EvidenceDNSAlgorithm            EvidenceKey = "dnsAlgorithm"
	EvidenceDNSFlags                EvidenceKey = "dnsFlags"
	EvidenceDNSKeyTags              EvidenceKey = "dnsKeyTags"
	EvidenceDNSRevokedKeyTags       EvidenceKey = "dnsRevokedKeyTags"
	EvidenceDNSRSABits              EvidenceKey = "dnsRSABits"
	EvidenceDNSDigestType           EvidenceKey = "dnsDigestType"
	EvidenceDNSKeyTag               EvidenceKey = "dnsKeyTag"
	EvidenceDNSApex                 EvidenceKey = "dnsApex"
	EvidenceDNSInconclusive         EvidenceKey = "dnsInconclusive"
	EvidenceDKIMEncoding            EvidenceKey = "dkimEncoding"
	EvidenceDKIMRSABits             EvidenceKey = "dkimRSABits"
	EvidenceDKIMRecordCount         EvidenceKey = "dkimRecordCount"
	EvidenceDKIMInvalid             EvidenceKey = "dkimInvalid"
	EvidenceDKIMHashAlgorithms      EvidenceKey = "dkimHashAlgorithms"
	EvidenceDKIMFlags               EvidenceKey = "dkimFlags"
	EvidenceDKIMRevoked             EvidenceKey = "dkimRevoked"
	EvidenceUnverified              EvidenceKey = "unverified"
	EvidenceCapHits                 EvidenceKey = "capHits"
	EvidenceVersions                EvidenceKey = "versions"
)

const PortHintPostgreSQL PortHintLabel = "postgresql"
const PortHintMySQL PortHintLabel = "mysql"

func ParsePortHintLabel(raw string) (PortHintLabel, error) {
	value := PortHintLabel(raw)
	if value == PortHintPostgreSQL || value == PortHintMySQL {
		return value, nil
	}
	return "", fmt.Errorf("unknown catalog port hint %q", raw)
}

func (value *PortHintLabel) UnmarshalText(data []byte) error {
	parsed, err := ParsePortHintLabel(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

const (
	SchemeUnset       Scheme = ""
	SchemeAuditPrefix Scheme = "audit:"
	SchemeTLS         Scheme = "tls"
	SchemeSSH         Scheme = "ssh"
	SchemeSMTP        Scheme = "smtp"
	SchemeIMAP        Scheme = "imap"
	SchemePOP3        Scheme = "pop3"
	SchemeLDAP        Scheme = "ldap"
	SchemePGSQL       Scheme = "pgsql"
	SchemeMySQL       Scheme = "mysql"
	SchemeDNSSEC      Scheme = "dnssec"
	SchemeDKIM        Scheme = "dkim"
	SchemeQUIC        Scheme = "quic"
)

func AuditScheme(tool ToolID) Scheme { return Scheme(string(SchemeAuditPrefix) + string(tool)) }
func ToolIDForScheme(scheme Scheme) ToolID {
	switch scheme {
	case SchemeTLS:
		return ToolTLS
	case SchemeSSH:
		return ToolSSH
	case SchemeSMTP:
		return ToolSMTPSTARTTLS
	case SchemeIMAP:
		return ToolIMAPSTARTTLS
	case SchemePOP3:
		return ToolPOP3STARTTLS
	case SchemeLDAP:
		return ToolLDAPSTARTTLS
	case SchemePGSQL:
		return ToolPGSQLTLS
	case SchemeMySQL:
		return ToolMySQLTLS
	case SchemeDNSSEC:
		return ToolDNSSECZone
	case SchemeDKIM:
		return ToolDKIMRecord
	case SchemeQUIC:
		return ToolQUIC
	}
	if strings.HasPrefix(string(scheme), string(SchemeAuditPrefix)) {
		tool, _ := ParseToolID(strings.TrimPrefix(string(scheme), string(SchemeAuditPrefix)))
		return tool
	}
	tool, _ := ParseToolID(string(scheme))
	return tool
}
func ParseScheme(raw string) (Scheme, error) {
	switch Scheme(raw) {
	case SchemeUnset, SchemeTLS, SchemeSSH, SchemeSMTP, SchemeIMAP, SchemePOP3, SchemeLDAP, SchemePGSQL, SchemeMySQL, SchemeDNSSEC, SchemeDKIM, SchemeQUIC:
		return Scheme(raw), nil
	}
	if strings.HasPrefix(raw, string(SchemeAuditPrefix)) {
		tool, err := ParseToolID(strings.TrimPrefix(raw, string(SchemeAuditPrefix)))
		if err == nil {
			return AuditScheme(tool), nil
		}
	}
	return SchemeUnset, fmt.Errorf("unknown scheme %q", raw)
}
func (v *Scheme) UnmarshalText(b []byte) error {
	parsed, err := ParseScheme(string(b))
	if err == nil {
		*v = parsed
	}
	return err
}

type NetworkProtocol string

const (
	NetworkTCP NetworkProtocol = "tcp"
	NetworkUDP NetworkProtocol = "udp"
)

func ParseNetworkProtocol(raw string) (NetworkProtocol, error) {
	v := NetworkProtocol(raw)
	if v == NetworkTCP || v == NetworkUDP {
		return v, nil
	}
	return "", fmt.Errorf("unknown network protocol %q", raw)
}
func (v *NetworkProtocol) UnmarshalText(b []byte) error {
	parsed, err := ParseNetworkProtocol(string(b))
	if err == nil {
		*v = parsed
	}
	return err
}

type UpgradeProtocol string

const (
	UpgradeNone  UpgradeProtocol = ""
	UpgradeSMTP  UpgradeProtocol = "smtp"
	UpgradeIMAP  UpgradeProtocol = "imap"
	UpgradePOP3  UpgradeProtocol = "pop3"
	UpgradeLDAP  UpgradeProtocol = "ldap"
	UpgradePGSQL UpgradeProtocol = "pgsql"
	UpgradeMySQL UpgradeProtocol = "mysql"
)

func ParseUpgradeProtocol(raw string) (UpgradeProtocol, error) {
	v := UpgradeProtocol(raw)
	switch v {
	case UpgradeNone, UpgradeSMTP, UpgradeIMAP, UpgradePOP3, UpgradeLDAP, UpgradePGSQL, UpgradeMySQL:
		return v, nil
	}
	return "", fmt.Errorf("unknown STARTTLS protocol %q", raw)
}
func (v *UpgradeProtocol) UnmarshalText(b []byte) error {
	parsed, err := ParseUpgradeProtocol(string(b))
	if err == nil {
		*v = parsed
	}
	return err
}

type ObservationKey string

const (
	ObservationTLS      ObservationKey = "tls"
	ObservationSSH      ObservationKey = "ssh"
	ObservationSTARTTLS ObservationKey = "starttls"
	ObservationLocal    ObservationKey = "local"
	ObservationDNS      ObservationKey = "dns"
	ObservationDKIM     ObservationKey = "dkim"
	ObservationQUIC     ObservationKey = "quic"
)

func ParseObservationKey(raw string) (ObservationKey, error) {
	v := ObservationKey(raw)
	switch v {
	case ObservationTLS, ObservationSSH, ObservationSTARTTLS, ObservationLocal, ObservationDNS, ObservationDKIM, ObservationQUIC:
		return v, nil
	}
	return "", fmt.Errorf("unknown observation key %q", raw)
}
func (v *ObservationKey) UnmarshalText(b []byte) error {
	parsed, err := ParseObservationKey(string(b))
	if err == nil {
		*v = parsed
	}
	return err
}

func parseCatalogEnum[T ~string](raw string, values []T, label string) (T, error) {
	for _, value := range values {
		if raw == string(value) {
			return value, nil
		}
	}
	var zero T
	return zero, fmt.Errorf("unknown %s %q", label, raw)
}

func ParseToolID(raw string) (ToolID, error) {
	return parseCatalogEnum(raw, ToolIDs, "tool id")
}
func (v *ToolID) UnmarshalText(b []byte) error {
	parsed, err := ParseToolID(string(b))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseCheckID(raw string) (CheckID, error) {
	return parseCatalogEnum(raw, CheckIDs, "check id")
}
func (v *CheckID) UnmarshalText(b []byte) error {
	parsed, err := ParseCheckID(string(b))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseReason(raw string) (Reason, error) {
	return parseCatalogEnum(raw, ReasonCodes, "reason code")
}
func (v *Reason) UnmarshalText(b []byte) error {
	parsed, err := ParseReason(string(b))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseProfile(raw string) (Profile, error) {
	v := Profile(raw)
	if v == Pragmatic || v == CNSA {
		return v, nil
	}
	return "", fmt.Errorf("unknown profile %q", raw)
}
func (v *Profile) UnmarshalText(b []byte) error {
	parsed, err := ParseProfile(string(b))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseOutcome(raw string) (Outcome, error) {
	v := Outcome(raw)
	switch v {
	case Pass, Warn, Fail, Info, Skipped, Error:
		return v, nil
	}
	return "", fmt.Errorf("unknown outcome %q", raw)
}
func (v *Outcome) UnmarshalText(b []byte) error {
	parsed, err := ParseOutcome(string(b))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseAnchor(raw string) (Anchor, error) {
	v := Anchor(raw)
	for _, a := range AnchorValues {
		if v == a {
			return v, nil
		}
	}
	return "", fmt.Errorf("unknown anchor %q", raw)
}
func (v *Anchor) UnmarshalText(b []byte) error {
	parsed, err := ParseAnchor(string(b))
	if err == nil {
		*v = parsed
	}
	return err
}
func ParseKind(raw string) (Kind, error) {
	v := Kind(raw)
	switch v {
	case KindTLS, KindSSH, KindSTARTTLS, KindLocal, KindDNS:
		return v, nil
	}
	return "", fmt.Errorf("unknown kind %q", raw)
}
func (v *Kind) UnmarshalText(b []byte) error {
	parsed, err := ParseKind(string(b))
	if err == nil {
		*v = parsed
	}
	return err
}

var EvidenceKeys = []EvidenceKey{
	EvidenceBanner, EvidenceBaselineVersion, EvidenceChainKeyAlgorithms, EvidenceClassicalAcceptedAlone,
	EvidenceErrorCode, EvidenceGroup, EvidenceHostKeysOffered, EvidenceHybridsAcceptedAlone,
	EvidenceInconclusive, EvidenceInformational, EvidenceIssuer, EvidenceKEXOffered, EvidenceKeyAlgorithm,
	EvidenceInterimResults, EvidenceIssuerCommonName, EvidenceLeaf, EvidenceModulusObserved, EvidenceOriginalBytes, EvidenceProbes, EvidenceRejectedAlone,
	EvidenceRemote, EvidenceRSASizeObserved, EvidenceSelectedGroup, EvidenceSelectionNote, EvidenceServerOrder,
	EvidenceSHA256, EvidenceSignatureAlgorithm, EvidenceTLS12, EvidenceTruncated, EvidenceVerifiedWithSystemRoots,
	EvidenceDNSAlgorithm, EvidenceDNSFlags, EvidenceDNSKeyTags, EvidenceDNSRevokedKeyTags, EvidenceDNSRSABits, EvidenceDNSDigestType, EvidenceDNSKeyTag, EvidenceDNSApex, EvidenceDNSInconclusive,
	EvidenceDKIMEncoding, EvidenceDKIMRSABits, EvidenceDKIMRecordCount, EvidenceDKIMInvalid, EvidenceDKIMHashAlgorithms, EvidenceDKIMFlags, EvidenceDKIMRevoked,
	EvidenceUnverified, EvidenceCapHits, EvidenceVersions,
}

func ParseEvidenceKey(raw string) (EvidenceKey, error) {
	for _, value := range EvidenceKeys {
		if raw == string(value) {
			return value, nil
		}
	}
	return "", fmt.Errorf("unknown evidence key %q", raw)
}
func (value *EvidenceKey) UnmarshalText(data []byte) error {
	parsed, err := ParseEvidenceKey(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}
