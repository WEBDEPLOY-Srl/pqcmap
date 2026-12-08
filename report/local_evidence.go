// SPDX-License-Identifier: Apache-2.0

package report

import "github.com/WEBDEPLOY-Srl/pqcmap/catalog"

// localEvidenceKeys selects the observed fields the text renderer shows for
// the local audit reasons. Kept apart from evidenceKeysByReason so the
// shared table is not edited by the audits stream.
var localEvidenceKeys = func() map[catalog.Reason][]catalog.EvidenceKey {
	out := map[catalog.Reason][]catalog.EvidenceKey{
		catalog.ReasonSSHDConfigExplicitLists:             {catalog.EvidenceDirectives},
		catalog.ReasonSSHDConfigDefaultsAssumed:           {catalog.EvidenceListsFromDefaults, catalog.EvidenceDefaultsVersion, catalog.EvidenceDetectedVersion},
		catalog.ReasonSSHDConfigEffectiveFromSSHDT:        {catalog.EvidenceHostKeyTypes},
		catalog.ReasonSSHDConfigUnparsedDirective:         {catalog.EvidenceDirective, catalog.EvidenceConfigFile, catalog.EvidenceConfigLine, catalog.EvidenceProblem},
		catalog.ReasonWireGuardPSKAllPeersPresent:         {catalog.EvidencePeerCount},
		catalog.ReasonWireGuardPSKMissingOnPeers:          {catalog.EvidencePeerCount, catalog.EvidencePeersWithoutPSK, catalog.EvidencePeerIndexesNoPSK},
		catalog.ReasonWireGuardPSKNoPeers:                 {catalog.EvidencePeerCount},
		catalog.ReasonGnuPGKeysPQCompositeUnknown:         {catalog.EvidenceKeyID, catalog.EvidenceAlgorithmID, catalog.EvidenceKeyLength, catalog.EvidenceCurveName},
		catalog.ReasonTLSConfGroupsHybridCNSAListed:       {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceGroupCount, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfGroupsHybridP384Only:         {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceGroupCount, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfGroupsHybridWithWeak:         {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceGroupCount, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfGroupsNoHybridListed:         {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceGroupCount, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfGroupsDefaultAssumed:         {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceSource, catalog.EvidenceDefaultBasis, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfGroupsUnknownName:            {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfDirectiveUnparsed:            {catalog.EvidenceDirectives, catalog.EvidenceDimensions, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfValueUnresolved:              {catalog.EvidenceDirectives, catalog.EvidenceDimensions, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfProtocolsTLS13Only:           {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceConfigured, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfProtocolsTLS12Allowed:        {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceConfigured, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfProtocolsTLS12Opportunistic:  {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceConfigured, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed: {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceConfigured, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfProtocolsDefaultAssumed:      {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceSource, catalog.EvidenceDefaultBasis, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfDHParamBelow3072:             {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceBits, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonTLSConfDHParam3072OrMore:            {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceBits, catalog.EvidenceContextsGraded, catalog.EvidenceContextsWithheld, catalog.EvidenceContextsSkippedNonTLS, catalog.EvidenceOutsideRootCerts},
		catalog.ReasonOpenVPNTLSCryptPresent:              {catalog.EvidenceSoftware, catalog.EvidenceScope, catalog.EvidenceDirective},
		catalog.ReasonOpenVPNTLSCryptAbsent:               {catalog.EvidenceSoftware, catalog.EvidenceScope},
	}
	for _, r := range []catalog.Reason{
		catalog.ReasonCaddyTLSCurvesUnset, catalog.ReasonCaddyTLSCurvesHybridP384Only, catalog.ReasonCaddyTLSCurvesIncludeWeak,
		catalog.ReasonCaddyTLSCurvesNoHybrid, catalog.ReasonCaddyTLSKeyTypeDefault, catalog.ReasonCaddyTLSKeyTypeP384OrRSA4096,
		catalog.ReasonCaddyTLSKeyTypeEd25519, catalog.ReasonCaddyTLSKeyTypeRSA2048, catalog.ReasonCaddyTLSProtocolsAllowTLS12,
		catalog.ReasonCaddyTLSProtocolsTLS13Only,
	} {
		out[r] = []catalog.EvidenceKey{catalog.EvidenceSites, catalog.EvidenceCurves, catalog.EvidenceKeyType}
	}
	for _, r := range []catalog.Reason{
		catalog.ReasonGnuPGKeysPQCompositeMLKEM1024, catalog.ReasonGnuPGKeysPQCompositeMLKEM768, catalog.ReasonGnuPGKeysPQCompositeMLDSA87,
		catalog.ReasonGnuPGKeysPQCompositeMLDSA65Or44, catalog.ReasonGnuPGKeysRSA3072OrMore, catalog.ReasonGnuPGKeysRSABelow3072,
		catalog.ReasonGnuPGKeysP384, catalog.ReasonGnuPGKeysP521, catalog.ReasonGnuPGKeysCurve25519, catalog.ReasonGnuPGKeysP256,
		catalog.ReasonGnuPGKeysDSAOrElgamal, catalog.ReasonGnuPGKeysNoExpiry,
	} {
		out[r] = []catalog.EvidenceKey{catalog.EvidenceKeyID}
	}
	return out
}()

func init() {
	for reason, keys := range localEvidenceKeys {
		evidenceKeysByReason[reason] = keys
	}
}
