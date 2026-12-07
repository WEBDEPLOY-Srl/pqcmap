// SPDX-License-Identifier: Apache-2.0

package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

type cbomGnuPGCurveName string

const (
	cbomGnuPGCurveCV25519  cbomGnuPGCurveName = "cv25519"
	cbomGnuPGCurveCV448    cbomGnuPGCurveName = "cv448"
	cbomGnuPGCurveEd25519  cbomGnuPGCurveName = "ed25519"
	cbomGnuPGCurveNISTP256 cbomGnuPGCurveName = "nistp256"
	cbomGnuPGCurveNISTP384 cbomGnuPGCurveName = "nistp384"
	cbomGnuPGCurveNISTP521 cbomGnuPGCurveName = "nistp521"
	cbomGnuPGCurveEd448    cbomGnuPGCurveName = "ed448"
)

// collectLocalCrypto inventories only algorithm evidence recorded by local audits.
func collectLocalCrypto(r Report) ([]cbomComponent, []cbomDependency) {
	components := map[string]cbomComponent{}
	dependencies := map[string][]string{}
	var ensureAlgorithm func(cbomAlgorithmSpec, string) string
	ensureAlgorithm = func(spec cbomAlgorithmSpec, location string) string {
		name := cbomAssetName(spec)
		ref := algorithmRef(name)
		if _, ok := components[ref]; !ok {
			level := (*int)(nil)
			if spec.hasNISTLevel {
				value := spec.nistLevel
				level = &value
			}
			components[ref] = cbomComponent{Type: ComponentCryptoAsset, Name: name, BOMRef: ref, CryptoProperties: &cbomCryptoProperties{
				AssetType: AssetAlgorithm, OID: spec.oid,
				Algorithm: &cbomAlgorithm{Primitive: spec.primitive, ParameterSetIdentifier: spec.parameter, Curve: spec.curve, NISTQuantumSecurityLevel: level},
			}}
		}
		component := components[ref]
		addCBOMOccurrence(&component, location)
		components[ref] = component
		if len(spec.parts) > 0 {
			parts := make([]string, 0, len(spec.parts))
			for _, part := range spec.parts {
				if partSpec, ok := cbomAlgorithms[part]; ok {
					parts = append(parts, ensureAlgorithm(partSpec, location))
				}
			}
			dependencies[ref] = append(dependencies[ref], parts...)
		}
		return ref
	}
	addProtocol := func(ref, name string, protocol *cbomProtocol, location string, properties []cbomProperty, refs []string) {
		component := cbomComponent{Type: ComponentCryptoAsset, Name: name, BOMRef: ref, Evidence: &cbomComponentEvidence{}, Properties: properties, CryptoProperties: &cbomCryptoProperties{AssetType: AssetProtocol, Protocol: protocol}}
		addCBOMOccurrence(&component, location)
		components[ref] = mergeCBOMComponent(components[ref], component)
		if len(refs) > 0 {
			dependencies[ref] = append(dependencies[ref], refs...)
		}
	}

	for targetIndex, target := range r.Targets {
		if !isLocalCryptoTool(target.Tool) {
			continue
		}
		if target.Tool == catalog.ToolWireGuardConfig && len(target.Errors) > 0 {
			continue
		}
		for _, finding := range target.Findings {
			location := localFindingLocation(target, finding)
			switch target.Tool {
			case catalog.ToolSSHDConfig:
				for _, raw := range append(cbomObservedStrings(finding.Observed, catalog.EvidenceKEXOffered), cbomObservedStrings(finding.Observed, catalog.EvidenceHostKeysOffered)...) {
					if spec, ok := cbomAlgorithmFor(raw); ok {
						ensureAlgorithm(spec, location)
					}
				}
				for _, raw := range cbomObservedStrings(finding.Observed, catalog.EvidenceHostKeyTypes) {
					if spec, ok := cbomAlgorithmFor(raw); ok {
						ensureAlgorithm(spec, location)
					}
				}
			case catalog.ToolCaddyfile:
				for _, raw := range cbomObservedStrings(finding.Observed, catalog.EvidenceCurves) {
					if spec, ok := cbomAlgorithmFor(raw); ok {
						ensureAlgorithm(spec, location)
					}
				}
				for _, raw := range cbomObservedStrings(finding.Observed, catalog.EvidenceKeyType) {
					if spec, ok := cbomSignatureAlgorithmFor(raw); ok {
						ensureAlgorithm(spec, location)
					}
				}
				if version, ok := caddyMinimumTLS(finding.Reason); ok {
					ref := fmt.Sprintf("protocol-local-%s-tls-%s", stableTargetRef(target.ID), stableRef(string(version)))
					addProtocol(ref,
						fmt.Sprintf("TLS %s minimum in %s", version, target.ID),
						&cbomProtocol{Type: ProtocolTLS, Version: version}, location, nil, nil)
				}
			case catalog.ToolWireGuardConfig:
				// WireGuard fixes X25519, ChaCha20-Poly1305, and BLAKE2s in its protocol.
				refs := []string{
					ensureAlgorithm(cbomAlgorithms[cbomAlgorithmX25519], location),
					ensureAlgorithm(cbomAlgorithms[cbomAlgorithmChaCha20Poly1305], location),
					ensureAlgorithm(cbomAlgorithms[cbomAlgorithmBLAKE2s], location),
				}
				var pskConfigured cbomPropertyValue
				switch finding.Reason {
				case catalog.ReasonWireGuardPSKAllPeersPresent:
					pskConfigured = cbomPropertyAllPeersPresent
				case catalog.ReasonWireGuardPSKMissingOnPeers:
					pskConfigured = cbomPropertySomePeerMissing
				}
				properties := []cbomProperty{}
				if pskConfigured != "" {
					properties = append(properties, cbomProperty{Name: cbomPropertyWireGuardPSKConfigured, Value: pskConfigured})
				}
				addProtocol(fmt.Sprintf("protocol-wireguard-%d", targetIndex), string(cbomProtocolNameWireGuard),
					&cbomProtocol{Type: ProtocolWireGuard, CryptoRefs: uniqueSorted(refs)}, location, properties, refs)
			case catalog.ToolGnuPGKeyring:
				if spec, ok := cbomGnuPGAlgorithm(finding); ok {
					ensureAlgorithm(spec, location)
				}
			case catalog.ToolX509File:
				if leaf, ok := localTLSLeaf(target); ok {
					if spec, found := cbomLocalSignatureFor(leaf.KeyAlgorithm); found {
						ensureAlgorithm(spec, location)
					}
					if spec, found := cbomSignatureAlgorithmFor(leaf.SignatureAlgorithm); found {
						ensureAlgorithm(spec, location)
					}
				}
				if raw := cbomObservedString(finding.Observed, catalog.EvidenceKeyAlgorithm); raw != "" {
					if spec, ok := cbomLocalSignatureFor(raw); ok {
						ensureAlgorithm(spec, location)
					}
				}
			case catalog.ToolJWKSFile:
				if raw := cbomObservedString(finding.Observed, catalog.EvidenceKeyAlgorithm); raw != "" {
					if spec, ok := cbomLocalSignatureFor(raw); ok {
						ensureAlgorithm(spec, location)
					}
				}
			}
		}
		if target.Tool == catalog.ToolWireGuardConfig && len(target.Errors) == 0 && len(target.Findings) == 0 {
			location := localTargetLocation(target)
			refs := []string{
				ensureAlgorithm(cbomAlgorithms[cbomAlgorithmX25519], location),
				ensureAlgorithm(cbomAlgorithms[cbomAlgorithmChaCha20Poly1305], location),
				ensureAlgorithm(cbomAlgorithms[cbomAlgorithmBLAKE2s], location),
			}
			addProtocol(fmt.Sprintf("protocol-wireguard-%d", targetIndex), string(cbomProtocolNameWireGuard),
				&cbomProtocol{Type: ProtocolWireGuard, CryptoRefs: uniqueSorted(refs)}, location, nil, refs)
		}
	}

	refs := make([]string, 0, len(components))
	for ref := range components {
		refs = append(refs, ref)
	}
	sort.Strings(refs)
	out := make([]cbomComponent, 0, len(refs))
	for _, ref := range refs {
		out = append(out, components[ref])
	}
	dependencyRefs := make([]string, 0, len(dependencies))
	for ref := range dependencies {
		dependencyRefs = append(dependencyRefs, ref)
	}
	sort.Strings(dependencyRefs)
	outDependencies := make([]cbomDependency, 0, len(dependencyRefs))
	for _, ref := range dependencyRefs {
		outDependencies = append(outDependencies, cbomDependency{Ref: ref, DependsOn: uniqueSorted(dependencies[ref])})
	}
	return out, outDependencies
}

func localTLSLeaf(target Target) (*tlsLeafObservation, bool) {
	if target.Observations.TLS == nil {
		return nil, false
	}
	data, err := json.Marshal(target.Observations.TLS)
	if err != nil {
		return nil, false
	}
	var value struct {
		Leaf *tlsLeafObservation `json:"leaf"`
	}
	if err := json.Unmarshal(data, &value); err != nil || value.Leaf == nil {
		return nil, false
	}
	return value.Leaf, true
}

func isLocalCryptoTool(tool catalog.ToolID) bool {
	switch tool {
	case catalog.ToolSSHDConfig, catalog.ToolCaddyfile, catalog.ToolWireGuardConfig, catalog.ToolGnuPGKeyring, catalog.ToolX509File, catalog.ToolJWKSFile:
		return true
	default:
		return false
	}
}

func cbomObservedStrings(observed map[string]any, key catalog.EvidenceKey) []string {
	value, ok := observed[string(key)]
	if !ok {
		return nil
	}
	switch values := value.(type) {
	case []string:
		return append([]string(nil), values...)
	case []any:
		out := make([]string, 0, len(values))
		for _, item := range values {
			if value, ok := item.(string); ok {
				out = append(out, value)
			}
		}
		return out
	case string:
		return []string{values}
	default:
		return nil
	}
}

func cbomObservedString(observed map[string]any, key catalog.EvidenceKey) string {
	values := cbomObservedStrings(observed, key)
	if len(values) == 0 {
		return ""
	}
	return values[0]
}

func cbomObservedInteger(observed map[string]any, key catalog.EvidenceKey) int {
	value, ok := observed[string(key)]
	if !ok {
		return 0
	}
	switch n := value.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	case json.Number:
		parsed, _ := n.Int64()
		return int(parsed)
	case string:
		parsed, _ := strconv.Atoi(n)
		return parsed
	default:
		return 0
	}
}

func cbomGnuPGAlgorithm(finding Finding) (cbomAlgorithmSpec, bool) {
	observed := finding.Observed
	id := cbomObservedInteger(observed, catalog.EvidenceAlgorithmID)
	length := cbomObservedInteger(observed, catalog.EvidenceKeyLength)
	curve := cbomGnuPGCurveName(cbomObservedString(observed, catalog.EvidenceCurveName))
	capabilities := strings.ToLower(cbomObservedString(observed, catalog.EvidenceCapabilities))
	withRSAKeySize := func(name cbomAlgorithmName) (cbomAlgorithmSpec, bool) {
		if length <= 0 {
			return cbomAlgorithmSpec{}, false
		}
		spec := cbomAlgorithms[name]
		spec.parameter = strconv.Itoa(length)
		spec.keySize = length
		return spec, true
	}
	switch id {
	case 1, 3:
		return withRSAKeySize(cbomAlgorithmRSA)
	case 2:
		return withRSAKeySize(cbomAlgorithmRSAEncryption)
	case 8:
		var prefix string
		var algorithm cbomAlgorithmName
		switch finding.Reason {
		case catalog.ReasonGnuPGKeysPQCompositeMLKEM768:
			prefix, algorithm = "ky768_", cbomAlgorithmMLKEM768
			if length != 768 {
				return cbomAlgorithmSpec{}, false
			}
		case catalog.ReasonGnuPGKeysPQCompositeMLKEM1024:
			prefix, algorithm = "ky1024_", cbomAlgorithmMLKEM1024
			if length != 1024 {
				return cbomAlgorithmSpec{}, false
			}
		default:
			return cbomAlgorithmSpec{}, false
		}
		if !strings.HasPrefix(string(curve), prefix) {
			return cbomAlgorithmSpec{}, false
		}
		curveName := strings.TrimPrefix(string(curve), prefix)
		var part cbomAlgorithmName
		switch cbomGnuPGCurveName(curveName) {
		case cbomGnuPGCurveCV25519:
			part = cbomAlgorithmX25519
		case cbomGnuPGCurveCV448:
			part = cbomAlgorithmX448
		case cbomGnuPGCurveNISTP256:
			part = cbomAlgorithmECDHP256
		case cbomGnuPGCurveNISTP384:
			part = cbomAlgorithmECDHP384
		case cbomGnuPGCurveNISTP521:
			part = cbomAlgorithmECDHP521
		default:
			return cbomAlgorithmSpec{}, false
		}
		return cbomGnuPGCombiner(algorithm, part)
	case 18:
		switch curve {
		case cbomGnuPGCurveCV25519:
			return cbomAlgorithms[cbomAlgorithmX25519], true
		case cbomGnuPGCurveNISTP256:
			return cbomAlgorithms[cbomAlgorithmECDHP256], true
		case cbomGnuPGCurveNISTP384:
			return cbomAlgorithms[cbomAlgorithmECDHP384], true
		case cbomGnuPGCurveNISTP521:
			return cbomAlgorithms[cbomAlgorithmECDHP521], true
		}
	case 19:
		switch curve {
		case cbomGnuPGCurveNISTP256:
			return cbomAlgorithms[cbomAlgorithmECDSAP256], true
		case cbomGnuPGCurveNISTP384:
			return cbomAlgorithms[cbomAlgorithmECDSAP384], true
		case cbomGnuPGCurveNISTP521:
			return cbomAlgorithms[cbomAlgorithmECDSAP521], true
		}
	case 22:
		if curve == cbomGnuPGCurveEd25519 {
			return cbomAlgorithms[cbomAlgorithmEd25519], true
		}
	case 25:
		if length == 255 {
			return cbomAlgorithms[cbomAlgorithmX25519], true
		}
	case 27:
		if length == 255 {
			return cbomAlgorithms[cbomAlgorithmEd25519], true
		}
	case 16, 20:
		return cbomAlgorithms[cbomAlgorithmElGamal], true
	case 17:
		return cbomAlgorithms[cbomAlgorithmDSA], true
	case 30:
		// ID 30 identifies the Ed25519 composite even when GnuPG leaves field 17 empty.
		if finding.Reason == catalog.ReasonGnuPGKeysPQCompositeMLDSA65Or44 && (curve == "" || curve == cbomGnuPGCurveEd25519) {
			return cbomAlgorithms[cbomAlgorithmGnuPGMLDSA65Ed25519], true
		}
	case 31:
		// ID 31 identifies the Ed448 composite even when GnuPG leaves field 17 empty.
		if finding.Reason == catalog.ReasonGnuPGKeysPQCompositeMLDSA87 && (curve == "" || curve == cbomGnuPGCurveEd448) {
			return cbomAlgorithms[cbomAlgorithmGnuPGMLDSA87Ed448], true
		}
	case 35:
		return cbomGnuPGHybrid35Or36(finding, capabilities)
	case 36:
		return cbomGnuPGHybrid35Or36(finding, capabilities)
	case 37:
		if finding.Reason == catalog.ReasonGnuPGKeysPQCompositeMLKEM768 {
			return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM768P384], true
		}
	case 38:
		if finding.Reason == catalog.ReasonGnuPGKeysPQCompositeMLKEM1024 {
			return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM1024P521], true
		}
	case 39:
		if finding.Reason == catalog.ReasonGnuPGKeysPQCompositeMLKEM768 {
			return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM768BrainpoolP384], true
		}
	case 40:
		if finding.Reason == catalog.ReasonGnuPGKeysPQCompositeMLKEM1024 {
			return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM1024BrainpoolP512], true
		}
	}
	return cbomAlgorithmSpec{}, false
}

func cbomGnuPGHybrid35Or36(finding Finding, capabilities string) (cbomAlgorithmSpec, bool) {
	encrypts := strings.ContainsAny(capabilities, "er")
	signs := strings.ContainsAny(capabilities, "scat")
	id := cbomObservedInteger(finding.Observed, catalog.EvidenceAlgorithmID)
	if encrypts == signs {
		return cbomAlgorithmSpec{}, false
	}
	switch {
	case finding.Reason == catalog.ReasonGnuPGKeysPQCompositeMLKEM768 && id == 35 && encrypts:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM768X25519], true
	case finding.Reason == catalog.ReasonGnuPGKeysPQCompositeMLKEM1024 && id == 36 && encrypts:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM1024X448], true
	case finding.Reason == catalog.ReasonGnuPGKeysPQCompositeMLDSA65Or44 && id == 35 && signs:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLDSA65Ed25519], true
	case finding.Reason == catalog.ReasonGnuPGKeysPQCompositeMLDSA87 && id == 36 && signs:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLDSA87Ed448], true
	default:
		return cbomAlgorithmSpec{}, false
	}
}

func cbomGnuPGCombiner(kem, classical cbomAlgorithmName) (cbomAlgorithmSpec, bool) {
	switch {
	case kem == cbomAlgorithmMLKEM768 && classical == cbomAlgorithmX25519:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM768X25519], true
	case kem == cbomAlgorithmMLKEM768 && classical == cbomAlgorithmX448:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM768X448], true
	case kem == cbomAlgorithmMLKEM1024 && classical == cbomAlgorithmX448:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM1024X448], true
	case kem == cbomAlgorithmMLKEM1024 && classical == cbomAlgorithmX25519:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM1024X25519], true
	case kem == cbomAlgorithmMLKEM768 && classical == cbomAlgorithmECDHP256:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM768P256], true
	case kem == cbomAlgorithmMLKEM768 && classical == cbomAlgorithmECDHP384:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM768P384], true
	case kem == cbomAlgorithmMLKEM768 && classical == cbomAlgorithmECDHP521:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM768P521], true
	case kem == cbomAlgorithmMLKEM1024 && classical == cbomAlgorithmECDHP256:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM1024P256], true
	case kem == cbomAlgorithmMLKEM1024 && classical == cbomAlgorithmECDHP384:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM1024P384], true
	case kem == cbomAlgorithmMLKEM1024 && classical == cbomAlgorithmECDHP521:
		return cbomAlgorithms[cbomAlgorithmGnuPGMLKEM1024P521], true
	default:
		return cbomAlgorithmSpec{}, false
	}
}

func cbomLocalSignatureFor(raw string) (cbomAlgorithmSpec, bool) {
	if spec, ok := cbomSignatureAlgorithmFor(raw); ok {
		return spec, true
	}
	if spec, ok := cbomAlgorithmFor(raw); ok {
		return spec, true
	}
	return cbomAlgorithmSpec{}, false
}

func caddyMinimumTLS(reason catalog.Reason) (cbomProtocolVersion, bool) {
	switch reason {
	case catalog.ReasonCaddyTLSProtocolsAllowTLS12:
		return cbomTLSVersion12, true
	case catalog.ReasonCaddyTLSProtocolsTLS13Only:
		return cbomTLSVersion13, true
	default:
		return "", false
	}
}

func addCBOMOccurrence(component *cbomComponent, location string) {
	if location == "" {
		return
	}
	if component.Evidence == nil {
		component.Evidence = &cbomComponentEvidence{}
	}
	component.Evidence.Occurrences = append(component.Evidence.Occurrences, cbomOccurrence{Location: location})
	locations := make([]string, 0, len(component.Evidence.Occurrences))
	for _, occurrence := range component.Evidence.Occurrences {
		locations = append(locations, occurrence.Location)
	}
	locations = uniqueSorted(locations)
	component.Evidence.Occurrences = make([]cbomOccurrence, 0, len(locations))
	for _, value := range locations {
		component.Evidence.Occurrences = append(component.Evidence.Occurrences, cbomOccurrence{Location: value})
	}
}

func localFindingLocation(target Target, finding Finding) string {
	path := cbomObservedString(finding.Observed, catalog.EvidenceConfigFile)
	if path == "" {
		path = cbomObservedString(finding.Observed, catalog.EvidenceCertificateFile)
	}
	if path == "" {
		path = localTargetLocation(target)
	}
	if line := cbomObservedInteger(finding.Observed, catalog.EvidenceConfigLine); line > 0 {
		return path + ":" + strconv.Itoa(line)
	}
	return path
}

func localTargetLocation(target Target) string {
	prefix := "audit://" + string(target.Tool) + "/"
	if strings.HasPrefix(target.ID, prefix) {
		return "/" + strings.TrimPrefix(target.ID, prefix)
	}
	return ""
}
