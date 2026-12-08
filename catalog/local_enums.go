// SPDX-License-Identifier: Apache-2.0

package catalog

// Check ids, reasons and evidence keys of the local audit tools. They live in
// their own file so that the shared enums.go lines stay untouched; init
// appends them to the parser tables before any other package runs.

const (
	CheckSSHDConfig       CheckID = "sshd.config"
	CheckWireGuardPSK     CheckID = "wireguard.psk"
	CheckCaddyTLS         CheckID = "caddy.tls"
	CheckGnuPGKeys        CheckID = "gnupg.keys"
	CheckTLSConfGroups    CheckID = "tlsconf.groups"
	CheckTLSConfProtocols CheckID = "tlsconf.protocols"
	CheckTLSConfDHParam   CheckID = "tlsconf.dhparam"
)

const (
	ReasonSSHDConfigExplicitLists      Reason = "sshd.config.explicit_lists"
	ReasonSSHDConfigDefaultsAssumed    Reason = "sshd.config.defaults_assumed"
	ReasonSSHDConfigEffectiveFromSSHDT Reason = "sshd.config.effective_from_sshd_t"
	ReasonSSHDConfigUnparsedDirective  Reason = "sshd.config.unparsed_directive"

	ReasonWireGuardPSKAllPeersPresent Reason = "wireguard.psk.all_peers_present"
	ReasonWireGuardPSKMissingOnPeers  Reason = "wireguard.psk.missing_on_peers"
	ReasonWireGuardPSKNoPeers         Reason = "wireguard.psk.no_peers"

	ReasonCaddyTLSCurvesUnset          Reason = "caddy.tls.curves_unset"
	ReasonCaddyTLSCurvesHybridP384Only Reason = "caddy.tls.curves_hybrid_p384_only"
	ReasonCaddyTLSCurvesIncludeWeak    Reason = "caddy.tls.curves_include_weak"
	ReasonCaddyTLSCurvesNoHybrid       Reason = "caddy.tls.curves_no_hybrid"
	ReasonCaddyTLSKeyTypeDefault       Reason = "caddy.tls.key_type_default"
	ReasonCaddyTLSKeyTypeP384OrRSA4096 Reason = "caddy.tls.key_type_p384_or_rsa4096"
	ReasonCaddyTLSKeyTypeEd25519       Reason = "caddy.tls.key_type_ed25519"
	ReasonCaddyTLSKeyTypeRSA2048       Reason = "caddy.tls.key_type_rsa2048"
	ReasonCaddyTLSProtocolsAllowTLS12  Reason = "caddy.tls.protocols_allow_tls12"
	ReasonCaddyTLSProtocolsTLS13Only   Reason = "caddy.tls.protocols_tls13_only"

	ReasonGnuPGKeysPQCompositeMLKEM1024       Reason = "gnupg.keys.pq_composite_mlkem1024"
	ReasonGnuPGKeysPQCompositeMLKEM768        Reason = "gnupg.keys.pq_composite_mlkem768"
	ReasonGnuPGKeysPQCompositeMLDSA87         Reason = "gnupg.keys.pq_composite_mldsa87"
	ReasonGnuPGKeysPQCompositeMLDSA65Or44     Reason = "gnupg.keys.pq_composite_mldsa65_or_44"
	ReasonGnuPGKeysPQCompositeUnknown         Reason = "gnupg.keys.pq_composite_unknown"
	ReasonGnuPGKeysRSA3072OrMore              Reason = "gnupg.keys.rsa_3072_or_more"
	ReasonGnuPGKeysRSABelow3072               Reason = "gnupg.keys.rsa_below_3072"
	ReasonGnuPGKeysP384                       Reason = "gnupg.keys.p384"
	ReasonGnuPGKeysP521                       Reason = "gnupg.keys.p521"
	ReasonGnuPGKeysCurve25519                 Reason = "gnupg.keys.curve25519"
	ReasonGnuPGKeysP256                       Reason = "gnupg.keys.p256"
	ReasonGnuPGKeysDSAOrElgamal               Reason = "gnupg.keys.dsa_or_elgamal"
	ReasonGnuPGKeysNoExpiry                   Reason = "gnupg.keys.no_expiry"
	ReasonTLSConfGroupsHybridCNSAListed       Reason = "tlsconf.groups.hybrid_cnsa_listed"
	ReasonTLSConfGroupsHybridP384Only         Reason = "tlsconf.groups.hybrid_p384_only"
	ReasonTLSConfGroupsHybridWithWeak         Reason = "tlsconf.groups.hybrid_with_weak"
	ReasonTLSConfGroupsNoHybridListed         Reason = "tlsconf.groups.no_hybrid_listed"
	ReasonTLSConfGroupsDefaultAssumed         Reason = "tlsconf.groups.default_assumed"
	ReasonTLSConfGroupsUnknownName            Reason = "tlsconf.groups.unknown_name"
	ReasonTLSConfProtocolsTLS13Only           Reason = "tlsconf.protocols.tls13_only"
	ReasonTLSConfProtocolsTLS12Allowed        Reason = "tlsconf.protocols.tls12_allowed"
	ReasonTLSConfProtocolsTLS12Opportunistic  Reason = "tlsconf.protocols.tls12_opportunistic"
	ReasonTLSConfProtocolsTLS11OrLowerAllowed Reason = "tlsconf.protocols.tls11_or_lower_allowed"
	ReasonTLSConfProtocolsDefaultAssumed      Reason = "tlsconf.protocols.default_assumed"
	ReasonTLSConfDHParamBelow3072             Reason = "tlsconf.dhparam.below_3072"
	ReasonTLSConfDHParam3072OrMore            Reason = "tlsconf.dhparam.3072_or_more"
	ReasonTLSConfDirectiveUnparsed            Reason = "tlsconf.directive_unparsed"
	ReasonTLSConfValueUnresolved              Reason = "tlsconf.value_unresolved"
)

// Evidence keys used in the observed maps of local audit findings. Values
// are public metadata only: never file contents, key material or PSKs.
const (
	EvidenceSource                EvidenceKey = "source"
	EvidenceKID                   EvidenceKey = "kid"
	EvidenceSites                 EvidenceKey = "sites"
	EvidenceCurves                EvidenceKey = "curves"
	EvidenceKeyType               EvidenceKey = "keyType"
	EvidenceTLSProtocols          EvidenceKey = "tlsProtocols"
	EvidenceKeyID                 EvidenceKey = "keyId"
	EvidenceAlgorithmID           EvidenceKey = "algorithmId"
	EvidenceKeyLength             EvidenceKey = "keyLength"
	EvidenceCurveName             EvidenceKey = "curveName"
	EvidenceKeyRole               EvidenceKey = "keyRole"
	EvidenceCapabilities          EvidenceKey = "capabilities"
	EvidencePeerCount             EvidenceKey = "peerCount"
	EvidencePeersWithoutPSK       EvidenceKey = "peersWithoutPSK"
	EvidencePeerIndexesNoPSK      EvidenceKey = "peerIndexesWithoutPSK"
	EvidenceDirectives            EvidenceKey = "directives"
	EvidenceDefaultsVersion       EvidenceKey = "defaultsVersion"
	EvidenceVersionDetected       EvidenceKey = "versionDetected"
	EvidenceDetectedVersion       EvidenceKey = "detectedVersion"
	EvidenceListsFromDefaults     EvidenceKey = "listsFromDefaults"
	EvidenceDirective             EvidenceKey = "directive"
	EvidenceConfigFile            EvidenceKey = "configFile"
	EvidenceConfigLine            EvidenceKey = "configLine"
	EvidenceProblem               EvidenceKey = "problem"
	EvidenceHostKeyTypes          EvidenceKey = "hostKeyTypes"
	EvidenceManualCertSites       EvidenceKey = "manualCertificateSites"
	EvidenceUnknownValues         EvidenceKey = "unknownValues"
	EvidenceCertificateFile       EvidenceKey = "certificateFile"
	EvidencePeersOmitted          EvidenceKey = "peersOmitted"
	EvidenceChainIncomplete       EvidenceKey = "chainIncomplete"
	EvidenceGroupCount            EvidenceKey = "groupCount"
	EvidenceSoftware              EvidenceKey = "software"
	EvidenceScope                 EvidenceKey = "scope"
	EvidenceConfigured            EvidenceKey = "configured"
	EvidenceBits                  EvidenceKey = "bits"
	EvidenceContextsGraded        EvidenceKey = "contextsGraded"
	EvidenceContextsWithheld      EvidenceKey = "contextsWithheld"
	EvidenceContextsSkippedNonTLS EvidenceKey = "contextsSkippedNonTLS"
	EvidenceOutsideRootCerts      EvidenceKey = "outsideRootCertificateReferences"
	EvidenceDefaultBasis          EvidenceKey = "defaultBasis"
	EvidenceDimensions            EvidenceKey = "dimensions"
)

// LocalCheckIDs, LocalReasonCodes and LocalEvidenceKeys are the closed sets
// this file adds to CheckIDs, ReasonCodes and EvidenceKeys.
var (
	LocalCheckIDs    = []CheckID{CheckSSHDConfig, CheckWireGuardPSK, CheckCaddyTLS, CheckGnuPGKeys}
	LocalReasonCodes = []Reason{
		ReasonSSHDConfigExplicitLists, ReasonSSHDConfigDefaultsAssumed, ReasonSSHDConfigEffectiveFromSSHDT, ReasonSSHDConfigUnparsedDirective,
		ReasonWireGuardPSKAllPeersPresent, ReasonWireGuardPSKMissingOnPeers, ReasonWireGuardPSKNoPeers,
		ReasonCaddyTLSCurvesUnset, ReasonCaddyTLSCurvesHybridP384Only, ReasonCaddyTLSCurvesIncludeWeak, ReasonCaddyTLSCurvesNoHybrid,
		ReasonCaddyTLSKeyTypeDefault, ReasonCaddyTLSKeyTypeP384OrRSA4096, ReasonCaddyTLSKeyTypeEd25519, ReasonCaddyTLSKeyTypeRSA2048,
		ReasonCaddyTLSProtocolsAllowTLS12, ReasonCaddyTLSProtocolsTLS13Only,
		ReasonGnuPGKeysPQCompositeMLKEM1024, ReasonGnuPGKeysPQCompositeMLKEM768, ReasonGnuPGKeysPQCompositeMLDSA87,
		ReasonGnuPGKeysPQCompositeMLDSA65Or44, ReasonGnuPGKeysPQCompositeUnknown, ReasonGnuPGKeysRSA3072OrMore,
		ReasonGnuPGKeysRSABelow3072, ReasonGnuPGKeysP384, ReasonGnuPGKeysP521, ReasonGnuPGKeysCurve25519,
		ReasonGnuPGKeysP256, ReasonGnuPGKeysDSAOrElgamal, ReasonGnuPGKeysNoExpiry,
		ReasonTLSConfGroupsHybridCNSAListed, ReasonTLSConfGroupsHybridP384Only, ReasonTLSConfGroupsHybridWithWeak,
		ReasonTLSConfGroupsNoHybridListed, ReasonTLSConfGroupsDefaultAssumed, ReasonTLSConfGroupsUnknownName,
		ReasonTLSConfProtocolsTLS13Only, ReasonTLSConfProtocolsTLS12Allowed, ReasonTLSConfProtocolsTLS12Opportunistic, ReasonTLSConfProtocolsTLS11OrLowerAllowed,
		ReasonTLSConfProtocolsDefaultAssumed, ReasonTLSConfDHParamBelow3072, ReasonTLSConfDHParam3072OrMore,
		ReasonTLSConfDirectiveUnparsed, ReasonTLSConfValueUnresolved,
	}
	LocalEvidenceKeys = []EvidenceKey{
		EvidenceSource, EvidenceKID, EvidenceSites, EvidenceCurves, EvidenceKeyType, EvidenceTLSProtocols,
		EvidenceKeyID, EvidenceAlgorithmID, EvidenceKeyLength, EvidenceCurveName, EvidenceKeyRole, EvidenceCapabilities,
		EvidencePeerCount, EvidencePeersWithoutPSK, EvidencePeerIndexesNoPSK, EvidenceDirectives, EvidenceDefaultsVersion,
		EvidenceVersionDetected, EvidenceDetectedVersion, EvidenceListsFromDefaults, EvidenceDirective, EvidenceConfigFile,
		EvidenceConfigLine, EvidenceProblem, EvidenceHostKeyTypes, EvidenceManualCertSites, EvidenceUnknownValues,
		EvidenceCertificateFile, EvidencePeersOmitted, EvidenceChainIncomplete,
		EvidenceGroupCount, EvidenceSoftware, EvidenceScope, EvidenceConfigured, EvidenceBits, EvidenceContextsGraded, EvidenceContextsWithheld, EvidenceContextsSkippedNonTLS, EvidenceOutsideRootCerts, EvidenceDefaultBasis, EvidenceDimensions,
	}
)

// CertificateSource names where a certificate audit took its key from.
type CertificateSource string

const (
	CertificateSourceFile       CertificateSource = "certificate-file"
	CertificateSourcePrivateKey CertificateSource = "private-key-file"
	CertificateSourceJWKS       CertificateSource = "jwks"
)

func init() {
	CheckIDs = append(CheckIDs, LocalCheckIDs...)
	ReasonCodes = append(ReasonCodes, LocalReasonCodes...)
	EvidenceKeys = append(EvidenceKeys, LocalEvidenceKeys...)
}
