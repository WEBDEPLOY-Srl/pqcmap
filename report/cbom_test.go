// SPDX-License-Identifier: Apache-2.0
package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
)

func cbomWireNames(values map[string]struct{}) []string {
	out := make([]string, 0, len(values))
	for value := range values {
		out = append(out, value)
	}
	return out
}

func cbomForTest(t *testing.T, target Target) map[string]any {
	t.Helper()
	r := Report{Scanner: Scanner{Name: ScannerPQCMap, Version: "test"}, Targets: []Target{target}}
	var out bytes.Buffer
	if err := r.CBOM(&out); err != nil {
		t.Fatal(err)
	}
	var bom map[string]any
	if err := json.Unmarshal(out.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	return bom
}

func cbomComponents(bom map[string]any) []map[string]any {
	items := bom["components"].([]any)
	components := make([]map[string]any, 0, len(items))
	for _, item := range items {
		components = append(components, item.(map[string]any))
	}
	return components
}

func TestCBOMECDSACertificateKeyIsSignatureAndNotNegotiatedGroup(t *testing.T) {
	o := tlsprobe.Observation{
		Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: string(cbomAlgorithmX25519)},
		Probes:   []tlsprobe.Probe{{Offered: "P-384", Result: tlsprobe.Rejected}},
		Leaf:     &tlsprobe.Leaf{Subject: "CN=server", Issuer: "CN=issuer", KeyAlgorithm: string(cbomAlgorithmECDSAP384), SignatureAlgorithm: "ECDSA-SHA384", NotAfter: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)},
	}
	target := Target{ID: "tls://server.example:443", Tool: catalog.ToolTLS, Name: "server.example", Verdict: catalog.Pass, Observations: Observations{TLS: o}}
	bom := cbomForTest(t, target)
	components := cbomComponents(bom)
	var protocol, key, certificate, publicKey, signature map[string]any
	for _, component := range components {
		crypto, _ := component["cryptoProperties"].(map[string]any)
		if crypto == nil {
			continue
		}
		if crypto["assetType"] == string(AssetAlgorithm) && component["name"] == string(cbomAlgorithmECDSAP384) {
			key = crypto
		}
		if crypto["assetType"] == string(AssetAlgorithm) && component["name"] == string(cbomAlgorithmECDSAWithSHA384) {
			signature = crypto
		}
		if related, ok := crypto["relatedCryptoMaterialProperties"].(map[string]any); ok && related["type"] == string(RelatedCryptoPublicKey) {
			publicKey = related
		}
		if crypto["assetType"] == string(AssetProtocol) {
			protocol = crypto
		}
		if crypto["assetType"] == string(AssetCertificate) {
			certificate = crypto
		}
	}
	if protocol == nil || key == nil || certificate == nil || publicKey == nil || signature == nil {
		t.Fatalf("missing protocol/key/certificate assets: %#v", components)
	}
	props := key["algorithmProperties"].(map[string]any)
	if props["primitive"] != string(PrimitiveSignature) || props["curve"] != string(cbomCurveNISTP384) || props["nistQuantumSecurityLevel"] != float64(0) {
		t.Fatalf("ECDSA P-384 properties = %#v", props)
	}
	if _, hasOID := key["oid"]; hasOID {
		t.Fatalf("ECDSA public-key asset has curve OID: %#v", key)
	}
	if signature["oid"] != "1.2.840.10045.4.3.3" {
		t.Fatalf("ECDSA signature OID = %v", signature["oid"])
	}
	if publicKey["algorithmRef"] != "algorithm-ecdsa-p-384" {
		t.Fatalf("related key algorithm ref = %#v", publicKey)
	}
	certProps := certificate["certificateProperties"].(map[string]any)
	if certProps["subjectPublicKeyRef"] != "public-key-0-0" || certProps["signatureAlgorithmRef"] != "algorithm-ecdsa-with-sha-384" {
		t.Fatalf("certificate key reference = %#v", certProps)
	}
	protocolProps := protocol["protocolProperties"].(map[string]any)
	refs := protocolProps["cryptoRefArray"].([]any)
	if len(refs) != 1 || refs[0] != "algorithm-x25519" {
		t.Fatalf("protocol references include leaf or rejected group: %#v", refs)
	}
}

func TestCBOMRSAPublicKeyMaterialCarriesSize(t *testing.T) {
	o := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: string(cbomAlgorithmX25519)}, Leaf: &tlsprobe.Leaf{KeyAlgorithm: "RSA-2048"}}
	bom := cbomForTest(t, Target{ID: "tls://server.example:443", Tool: catalog.ToolTLS, Name: "server.example", Observations: Observations{TLS: o}})
	for _, component := range cbomComponents(bom) {
		properties, _ := component["cryptoProperties"].(map[string]any)
		related, _ := properties["relatedCryptoMaterialProperties"].(map[string]any)
		if related == nil || related["type"] != string(RelatedCryptoPublicKey) {
			continue
		}
		if component["name"] != "public key tls://server.example:443" || related["size"] != float64(2048) || related["algorithmRef"] != "algorithm-rsa-2048" {
			t.Fatalf("RSA public-key component = %#v", component)
		}
		return
	}
	t.Fatal("RSA related public-key asset missing")
}

func TestCBOMOmitsProtocolForInconclusiveTLSBaseline(t *testing.T) {
	o := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Inconclusive}, Probes: []tlsprobe.Probe{}}
	target := Target{ID: "tls://server.example:443", Tool: catalog.ToolTLS, Name: "server.example", Observations: Observations{TLS: o}}
	if components := cbomComponents(cbomForTest(t, target)); len(components) != 0 {
		t.Fatalf("inconclusive baseline emitted components: %#v", components)
	}
}

func TestCBOMOmitsSTARTTLSProtocolWhenNotOfferedOrTLSMissing(t *testing.T) {
	for _, tc := range []struct {
		name        string
		offered     bool
		observation any
	}{
		{"not offered", false, (*tlsprobe.Observation)(nil)},
		{"offered but TLS missing", true, (*tlsprobe.Observation)(nil)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := NewSMTPStartTLSObservation("220 ready", []string{}, tc.offered, tc.observation)
			target := Target{ID: "smtp://mail.example:25", Tool: catalog.ToolSMTPSTARTTLS, Name: "mail.example", Observations: Observations{STARTTLS: start}}
			if components := cbomComponents(cbomForTest(t, target)); len(components) != 0 {
				t.Fatalf("missing TLS handshake emitted components: %#v", components)
			}
		})
	}
}

func TestCBOMHybridCryptoRefsDoNotListCombinerParts(t *testing.T) {
	o := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: string(cbomAlgorithmTLSX25519MLKEM768)}}
	target := Target{ID: "tls://server.example:443", Tool: catalog.ToolTLS, Name: "server.example", Observations: Observations{TLS: o}}
	bom := cbomForTest(t, target)
	components := cbomComponents(bom)
	var protocolRef string
	for _, component := range components {
		if component["type"] != string(ComponentCryptoAsset) {
			continue
		}
		properties, _ := component["cryptoProperties"].(map[string]any)
		if properties == nil || properties["assetType"] != string(AssetProtocol) {
			continue
		}
		protocol := properties["protocolProperties"].(map[string]any)
		refs := protocol["cryptoRefArray"].([]any)
		want := algorithmRef(string(cbomAlgorithmTLSX25519MLKEM768))
		if len(refs) != 1 || refs[0] != want {
			t.Fatalf("hybrid protocol refs = %#v, want only %s", refs, want)
		}
		if !sort.SliceIsSorted(refs, func(i, j int) bool { return refs[i].(string) < refs[j].(string) }) {
			t.Fatalf("protocol refs are not sorted: %#v", refs)
		}
		protocolRef = component["bom-ref"].(string)
	}
	dependencies := bom["dependencies"].([]any)
	byRef := map[string][]any{}
	for _, item := range dependencies {
		row := item.(map[string]any)
		byRef[row["ref"].(string)] = row["dependsOn"].([]any)
	}
	parts := byRef[algorithmRef(string(cbomAlgorithmTLSX25519MLKEM768))]
	wantParts := []any{algorithmRef(string(cbomAlgorithmMLKEM768)), algorithmRef(string(cbomAlgorithmX25519))}
	if len(parts) != len(wantParts) || parts[0] != wantParts[0] || parts[1] != wantParts[1] {
		t.Fatalf("hybrid parts = %#v, want %#v", parts, wantParts)
	}
	if protocolRef == "" || len(byRef[protocolRef]) != 1 || byRef[protocolRef][0] != algorithmRef(string(cbomAlgorithmTLSX25519MLKEM768)) {
		t.Fatalf("protocol dependency = %#v", byRef[protocolRef])
	}
	if !sort.SliceIsSorted(byRef[protocolRef], func(i, j int) bool { return byRef[protocolRef][i].(string) < byRef[protocolRef][j].(string) }) {
		t.Fatalf("protocol dependencies are not sorted: %#v", byRef[protocolRef])
	}
}

func TestCBOMIncludesTLS12AsSeparateVersionAndToolVersion(t *testing.T) {
	o := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: string(cbomAlgorithmX25519)}, TLS12: &tlsprobe.Probe{Result: tlsprobe.Accepted}, Leaf: &tlsprobe.Leaf{KeyAlgorithm: "RSA-2048"}}
	r := Report{Scanner: Scanner{Name: ScannerPQCMap, Version: "test-version"}, Targets: []Target{{ID: "tls://server.example:443", Tool: catalog.ToolTLS, Name: "server.example", Observations: Observations{TLS: o}}}}
	var out bytes.Buffer
	if err := r.CBOM(&out); err != nil {
		t.Fatal(err)
	}
	var bom map[string]any
	if err := json.Unmarshal(out.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	tools := bom["metadata"].(map[string]any)["tools"].(map[string]any)["components"].([]any)
	if tools[0].(map[string]any)["version"] != r.Scanner.Version {
		t.Fatalf("tool version missing: %#v", tools[0])
	}
	versions := map[string]map[string]any{}
	for _, component := range cbomComponents(bom) {
		props, _ := component["cryptoProperties"].(map[string]any)
		if props == nil || props["assetType"] != string(AssetProtocol) {
			continue
		}
		protocol := props["protocolProperties"].(map[string]any)
		versions[protocol["version"].(string)] = component
	}
	if versions["1.2"] == nil || versions["1.3"] == nil || versions["1.2"]["name"] != "tls 1.2" || versions["1.3"]["name"] != "tls 1.3" || versions["1.2"]["bom-ref"] == versions["1.3"]["bom-ref"] {
		t.Fatalf("protocol versions = %#v", versions)
	}
	var tls12Dependency []any
	for _, item := range bom["dependencies"].([]any) {
		row := item.(map[string]any)
		if row["ref"] == versions["1.2"]["bom-ref"] {
			tls12Dependency = row["dependsOn"].([]any)
		}
	}
	for _, ref := range tls12Dependency {
		if ref == "certificate-0-0" {
			t.Fatalf("TLS 1.2 dependency inherited TLS 1.3 certificate: %#v", tls12Dependency)
		}
	}
}

func TestCBOMProtocolNamesUseTypeAndVersionWithUniqueRefs(t *testing.T) {
	observation := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: string(cbomAlgorithmX25519)}}
	r := Report{Targets: []Target{
		{ID: "tls://192.0.2.1:443", Tool: catalog.ToolTLS, Name: "alpha.example", Observations: Observations{TLS: observation}},
		{ID: "tls://192.0.2.1:443", Tool: catalog.ToolTLS, Name: "beta.example", Observations: Observations{TLS: observation}},
	}}
	var out bytes.Buffer
	if err := r.CBOM(&out); err != nil {
		t.Fatal(err)
	}
	var bom map[string]any
	if err := json.Unmarshal(out.Bytes(), &bom); err != nil {
		t.Fatal(err)
	}
	names := map[string]bool{}
	for _, component := range cbomComponents(bom) {
		props, _ := component["cryptoProperties"].(map[string]any)
		if props != nil && props["assetType"] == string(AssetProtocol) {
			names[component["name"].(string)] = true
		}
	}
	if len(names) != 1 || !names["tls 1.3"] {
		t.Fatalf("protocol names must be type and version; got %#v", names)
	}
	refs := map[string]bool{}
	for _, component := range cbomComponents(bom) {
		if component["type"] == string(ComponentCryptoAsset) && component["name"] == "tls 1.3" {
			refs[component["bom-ref"].(string)] = true
		}
	}
	if len(refs) != 2 {
		t.Fatalf("protocol bom-refs not unique: %#v", refs)
	}
}

func TestCBOMSSHHybridComponentsKeepSSHNamesAndPartsAsDependencies(t *testing.T) {
	o := sshprobe.Observation{Banner: "SSH-2.0-OpenSSH_9.6", KEXOffered: cbomWireNames(map[string]struct{}{"mlkem768x25519-sha256": {}, "mlkem768nistp256-sha256": {}, "sntrup761x25519-sha512": {}, "ecdh-sha2-nistp384": {}}), HostKeysOffered: cbomWireNames(map[string]struct{}{"ssh-ed25519": {}, "ecdsa-sha2-nistp384": {}, "rsa-sha2-512": {}}), CiphersOffered: []string{"aes256-ctr"}}
	target := Target{ID: "ssh://server.example:22", Tool: catalog.ToolSSH, Name: "server.example", Observations: Observations{SSH: o}}
	bom := cbomForTest(t, target)
	components := cbomComponents(bom)
	wantNames := map[string]bool{string(cbomAlgorithmSSHMLKEM768X25519): false, string(cbomAlgorithmSSHMLKEM768P256): false, string(cbomAlgorithmSSHSNTRUPX25519): false, string(cbomAlgorithmECDHP384): false, string(cbomAlgorithmECDSAP384): false, string(cbomAlgorithmEd25519): false, string(cbomAlgorithmRSA): false}
	for _, component := range components {
		if name, ok := component["name"].(string); ok {
			if _, exists := wantNames[name]; exists {
				wantNames[name] = true
			}
		}
		if crypto, ok := component["cryptoProperties"].(map[string]any); ok && crypto["assetType"] == string(AssetProtocol) {
			protocol := crypto["protocolProperties"].(map[string]any)
			if refs, exists := protocol["cryptoRefArray"]; exists && len(refs.([]any)) != 0 {
				t.Fatalf("SSH unnegotiated offers in cryptoRefArray: %#v", refs)
			}
			ciphers := protocol["cipherSuites"].([]any)
			if len(ciphers) != 1 || ciphers[0].(map[string]any)["name"] != "aes256-ctr" {
				t.Fatalf("SSH cipher inventory = %#v", ciphers)
			}
		}
	}
	for name, found := range wantNames {
		if !found {
			t.Errorf("missing SSH asset %q", name)
		}
	}
	dependencies := bom["dependencies"].([]any)
	byRef := map[string][]any{}
	for _, item := range dependencies {
		row := item.(map[string]any)
		byRef[row["ref"].(string)] = row["dependsOn"].([]any)
	}
	for _, ref := range []string{algorithmRef(string(cbomAlgorithmSSHMLKEM768X25519)), algorithmRef(string(cbomAlgorithmSSHMLKEM768P256)), algorithmRef(string(cbomAlgorithmSSHSNTRUPX25519))} {
		if len(byRef[ref]) == 0 {
			t.Errorf("combiner %s lacks parts dependency", ref)
		}
	}
	for _, component := range components {
		if component["name"] == string(cbomAlgorithmSSHSNTRUPX25519) {
			props := component["cryptoProperties"].(map[string]any)["algorithmProperties"].(map[string]any)
			if _, exists := props["nistQuantumSecurityLevel"]; exists {
				t.Fatalf("sntrup assigned NIST category: %#v", props)
			}
		}
	}
}

func TestCBOMAlgorithmMapping(t *testing.T) {
	type expected struct {
		name         cbomAlgorithmName
		primitive    Primitive
		curve        cbomCurve
		oid          string
		parameter    string
		levelPresent bool
		level        int
		parts        []cbomAlgorithmName
	}
	tests := map[string]expected{
		"MLKEM512":                     {name: cbomAlgorithmMLKEM512, primitive: PrimitiveKEM, parameter: string(cbomAlgorithmMLKEM512), oid: "2.16.840.1.101.3.4.4.1", levelPresent: true, level: 1},
		"mlkem512":                     {name: cbomAlgorithmMLKEM512, primitive: PrimitiveKEM, parameter: string(cbomAlgorithmMLKEM512), oid: "2.16.840.1.101.3.4.4.1", levelPresent: true, level: 1},
		"ML-KEM-512":                   {name: cbomAlgorithmMLKEM512, primitive: PrimitiveKEM, parameter: string(cbomAlgorithmMLKEM512), oid: "2.16.840.1.101.3.4.4.1", levelPresent: true, level: 1},
		"ml-kem-512":                   {name: cbomAlgorithmMLKEM512, primitive: PrimitiveKEM, parameter: string(cbomAlgorithmMLKEM512), oid: "2.16.840.1.101.3.4.4.1", levelPresent: true, level: 1},
		"MLKEM768":                     {name: cbomAlgorithmMLKEM768, primitive: PrimitiveKEM, parameter: string(cbomAlgorithmMLKEM768), oid: "2.16.840.1.101.3.4.4.2", levelPresent: true, level: 3},
		"ML-KEM-768":                   {name: cbomAlgorithmMLKEM768, primitive: PrimitiveKEM, parameter: string(cbomAlgorithmMLKEM768), oid: "2.16.840.1.101.3.4.4.2", levelPresent: true, level: 3},
		"mlkem768":                     {name: cbomAlgorithmMLKEM768, primitive: PrimitiveKEM, parameter: string(cbomAlgorithmMLKEM768), oid: "2.16.840.1.101.3.4.4.2", levelPresent: true, level: 3},
		"ml-kem-768":                   {name: cbomAlgorithmMLKEM768, primitive: PrimitiveKEM, parameter: string(cbomAlgorithmMLKEM768), oid: "2.16.840.1.101.3.4.4.2", levelPresent: true, level: 3},
		"MLKEM1024":                    {name: cbomAlgorithmMLKEM1024, primitive: PrimitiveKEM, parameter: string(cbomAlgorithmMLKEM1024), oid: "2.16.840.1.101.3.4.4.3", levelPresent: true, level: 5},
		"mlkem1024":                    {name: cbomAlgorithmMLKEM1024, primitive: PrimitiveKEM, parameter: string(cbomAlgorithmMLKEM1024), oid: "2.16.840.1.101.3.4.4.3", levelPresent: true, level: 5},
		"ml-kem-1024":                  {name: cbomAlgorithmMLKEM1024, primitive: PrimitiveKEM, parameter: string(cbomAlgorithmMLKEM1024), oid: "2.16.840.1.101.3.4.4.3", levelPresent: true, level: 5},
		"ML-DSA-44":                    {name: cbomAlgorithmMLDSA44, primitive: PrimitiveSignature, parameter: string(cbomAlgorithmMLDSA44), oid: "2.16.840.1.101.3.4.3.17", levelPresent: true, level: 2},
		"ml-dsa-44":                    {name: cbomAlgorithmMLDSA44, primitive: PrimitiveSignature, parameter: string(cbomAlgorithmMLDSA44), oid: "2.16.840.1.101.3.4.3.17", levelPresent: true, level: 2},
		"ML-DSA-65":                    {name: cbomAlgorithmMLDSA65, primitive: PrimitiveSignature, parameter: string(cbomAlgorithmMLDSA65), oid: "2.16.840.1.101.3.4.3.18", levelPresent: true, level: 3},
		"ml-dsa-65":                    {name: cbomAlgorithmMLDSA65, primitive: PrimitiveSignature, parameter: string(cbomAlgorithmMLDSA65), oid: "2.16.840.1.101.3.4.3.18", levelPresent: true, level: 3},
		"ML-DSA-87":                    {name: cbomAlgorithmMLDSA87, primitive: PrimitiveSignature, parameter: string(cbomAlgorithmMLDSA87), oid: "2.16.840.1.101.3.4.3.19", levelPresent: true, level: 5},
		"ml-dsa-87":                    {name: cbomAlgorithmMLDSA87, primitive: PrimitiveSignature, parameter: string(cbomAlgorithmMLDSA87), oid: "2.16.840.1.101.3.4.3.19", levelPresent: true, level: 5},
		"X25519":                       {name: cbomAlgorithmX25519, primitive: PrimitiveKeyAgree, curve: cbomCurveOtherCurve25519, oid: "1.3.101.110", levelPresent: true, level: 0},
		"x25519":                       {name: cbomAlgorithmX25519, primitive: PrimitiveKeyAgree, curve: cbomCurveOtherCurve25519, oid: "1.3.101.110", levelPresent: true, level: 0},
		"curve25519-sha256":            {name: cbomAlgorithmX25519, primitive: PrimitiveKeyAgree, curve: cbomCurveOtherCurve25519, oid: "1.3.101.110", levelPresent: true, level: 0},
		"curve25519-sha256@libssh.org": {name: cbomAlgorithmX25519, primitive: PrimitiveKeyAgree, curve: cbomCurveOtherCurve25519, oid: "1.3.101.110", levelPresent: true, level: 0},
		"ECDH P-256":                   {name: cbomAlgorithmECDHP256, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP256, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"ECDH P-384":                   {name: cbomAlgorithmECDHP384, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP384, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"ECDH P-521":                   {name: cbomAlgorithmECDHP521, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP521, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"ecdh p-256":                   {name: cbomAlgorithmECDHP256, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP256, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"ecdh p-384":                   {name: cbomAlgorithmECDHP384, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP384, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"ecdh p-521":                   {name: cbomAlgorithmECDHP521, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP521, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"p-256":                        {name: cbomAlgorithmECDHP256, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP256, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"p-384":                        {name: cbomAlgorithmECDHP384, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP384, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"p-521":                        {name: cbomAlgorithmECDHP521, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP521, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"ecdh-sha2-nistp256":           {name: cbomAlgorithmECDHP256, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP256, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"ecdh-sha2-nistp384":           {name: cbomAlgorithmECDHP384, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP384, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"ecdh-sha2-nistp521":           {name: cbomAlgorithmECDHP521, primitive: PrimitiveKeyAgree, curve: cbomCurveNISTP521, oid: "1.3.132.1.12", levelPresent: true, level: 0},
		"ECDSA P-256":                  {name: cbomAlgorithmECDSAP256, primitive: PrimitiveSignature, curve: cbomCurveNISTP256, levelPresent: true, level: 0},
		"ECDSA P-384":                  {name: cbomAlgorithmECDSAP384, primitive: PrimitiveSignature, curve: cbomCurveNISTP384, levelPresent: true, level: 0},
		"ECDSA P-521":                  {name: cbomAlgorithmECDSAP521, primitive: PrimitiveSignature, curve: cbomCurveNISTP521, levelPresent: true, level: 0},
		"ecdsa-sha2-nistp256":          {name: cbomAlgorithmECDSAP256, primitive: PrimitiveSignature, curve: cbomCurveNISTP256, levelPresent: true, level: 0},
		"ecdsa-sha2-nistp384":          {name: cbomAlgorithmECDSAP384, primitive: PrimitiveSignature, curve: cbomCurveNISTP384, levelPresent: true, level: 0},
		"ecdsa-sha2-nistp521":          {name: cbomAlgorithmECDSAP521, primitive: PrimitiveSignature, curve: cbomCurveNISTP521, levelPresent: true, level: 0},
		"ecdsa p-256":                  {name: cbomAlgorithmECDSAP256, primitive: PrimitiveSignature, curve: cbomCurveNISTP256, levelPresent: true, level: 0},
		"ecdsa p-384":                  {name: cbomAlgorithmECDSAP384, primitive: PrimitiveSignature, curve: cbomCurveNISTP384, levelPresent: true, level: 0},
		"ecdsa p-521":                  {name: cbomAlgorithmECDSAP521, primitive: PrimitiveSignature, curve: cbomCurveNISTP521, levelPresent: true, level: 0},
		"ecdsa-sha2-nistp256-cert-v01@openssh.com": {name: cbomAlgorithmECDSAP256, primitive: PrimitiveSignature, curve: cbomCurveNISTP256, levelPresent: true, level: 0},
		"ecdsa-sha2-nistp384-cert-v01@openssh.com": {name: cbomAlgorithmECDSAP384, primitive: PrimitiveSignature, curve: cbomCurveNISTP384, levelPresent: true, level: 0},
		"ecdsa-sha2-nistp521-cert-v01@openssh.com": {name: cbomAlgorithmECDSAP521, primitive: PrimitiveSignature, curve: cbomCurveNISTP521, levelPresent: true, level: 0},
		"sk-ecdsa-sha2-nistp256@openssh.com":       {name: cbomAlgorithmSKECDSAP256, primitive: PrimitiveSignature, curve: cbomCurveNISTP256, levelPresent: true, level: 0},
		"RSA-2048":                                 {name: cbomAlgorithmRSA, primitive: PrimitiveSignature, oid: "1.2.840.113549.1.1.1", parameter: "2048", levelPresent: true, level: 0},
		"RSA-4096":                                 {name: cbomAlgorithmRSA, primitive: PrimitiveSignature, oid: "1.2.840.113549.1.1.1", parameter: "4096", levelPresent: true, level: 0},
		"ssh-rsa":                                  {name: cbomAlgorithmRSA, primitive: PrimitiveSignature, oid: "1.2.840.113549.1.1.1", levelPresent: true, level: 0},
		"rsa-sha2-256":                             {name: cbomAlgorithmRSA, primitive: PrimitiveSignature, oid: "1.2.840.113549.1.1.1", levelPresent: true, level: 0},
		"rsa-sha2-512":                             {name: cbomAlgorithmRSA, primitive: PrimitiveSignature, oid: "1.2.840.113549.1.1.1", levelPresent: true, level: 0},
		"rsa-sha2-256-cert-v01@openssh.com":        {name: cbomAlgorithmRSA, primitive: PrimitiveSignature, oid: "1.2.840.113549.1.1.1", levelPresent: true, level: 0},
		"rsa-sha2-512-cert-v01@openssh.com":        {name: cbomAlgorithmRSA, primitive: PrimitiveSignature, oid: "1.2.840.113549.1.1.1", levelPresent: true, level: 0},
		"ssh-rsa-cert-v01@openssh.com":             {name: cbomAlgorithmRSA, primitive: PrimitiveSignature, oid: "1.2.840.113549.1.1.1", levelPresent: true, level: 0},
		"ssh-ed25519":                              {name: cbomAlgorithmEd25519, primitive: PrimitiveSignature, curve: cbomCurveOtherEd25519, oid: "1.3.101.112", levelPresent: true, level: 0},
		"ssh-ed25519-cert-v01@openssh.com":         {name: cbomAlgorithmEd25519, primitive: PrimitiveSignature, curve: cbomCurveOtherEd25519, oid: "1.3.101.112", levelPresent: true, level: 0},
		"sk-ssh-ed25519@openssh.com":               {name: cbomAlgorithmSKSSHED25519, primitive: PrimitiveSignature, curve: cbomCurveOtherEd25519, oid: "1.3.101.112", levelPresent: true, level: 0},
		"ed25519":                                  {name: cbomAlgorithmEd25519, primitive: PrimitiveSignature, curve: cbomCurveOtherEd25519, oid: "1.3.101.112", levelPresent: true, level: 0},
		"pureed25519":                              {name: cbomAlgorithmEd25519, primitive: PrimitiveSignature, curve: cbomCurveOtherEd25519, oid: "1.3.101.112", levelPresent: true, level: 0},
		"ssh-dss":                                  {name: cbomAlgorithmDSA, primitive: PrimitiveSignature, curve: cbomCurveUnset, levelPresent: true, level: 0},
		"ssh-dss-cert-v01@openssh.com":             {name: cbomAlgorithmDSA, primitive: PrimitiveSignature, curve: cbomCurveUnset, levelPresent: true, level: 0},
		"DSA":                                      {name: cbomAlgorithmDSA, primitive: PrimitiveSignature, curve: cbomCurveUnset, levelPresent: true, level: 0},
		"dsa":                                      {name: cbomAlgorithmDSA, primitive: PrimitiveSignature, curve: cbomCurveUnset, levelPresent: true, level: 0},
		"ssh-mldsa44-ed25519":                      {name: cbomAlgorithmSSHMLDSA44Ed25519, primitive: PrimitiveCombiner, parameter: string(cbomAlgorithmSSHMLDSA44Ed25519), curve: cbomCurveOtherEd25519, levelPresent: true, level: 2, parts: []cbomAlgorithmName{cbomAlgorithmMLDSA44, cbomAlgorithmEd25519}},
		"X25519MLKEM768":                           {name: cbomAlgorithmTLSX25519MLKEM768, primitive: PrimitiveCombiner, parameter: string(cbomAlgorithmTLSX25519MLKEM768), curve: cbomCurveOtherCurve25519, levelPresent: true, level: 3, parts: []cbomAlgorithmName{cbomAlgorithmX25519, cbomAlgorithmMLKEM768}},
		"SecP256r1MLKEM768":                        {name: cbomAlgorithmTLSP256MLKEM768, primitive: PrimitiveCombiner, parameter: string(cbomAlgorithmTLSP256MLKEM768), curve: cbomCurveNISTP256, levelPresent: true, level: 3, parts: []cbomAlgorithmName{cbomAlgorithmECDHP256, cbomAlgorithmMLKEM768}},
		"SecP384r1MLKEM1024":                       {name: cbomAlgorithmTLSP384MLKEM1024, primitive: PrimitiveCombiner, parameter: string(cbomAlgorithmTLSP384MLKEM1024), curve: cbomCurveNISTP384, levelPresent: true, level: 5, parts: []cbomAlgorithmName{cbomAlgorithmECDHP384, cbomAlgorithmMLKEM1024}},
		"x25519mlkem768":                           {name: cbomAlgorithmTLSX25519MLKEM768, primitive: PrimitiveCombiner, parameter: string(cbomAlgorithmTLSX25519MLKEM768), curve: cbomCurveOtherCurve25519, levelPresent: true, level: 3, parts: []cbomAlgorithmName{cbomAlgorithmX25519, cbomAlgorithmMLKEM768}},
		"secp256r1mlkem768":                        {name: cbomAlgorithmTLSP256MLKEM768, primitive: PrimitiveCombiner, parameter: string(cbomAlgorithmTLSP256MLKEM768), curve: cbomCurveNISTP256, levelPresent: true, level: 3, parts: []cbomAlgorithmName{cbomAlgorithmECDHP256, cbomAlgorithmMLKEM768}},
		"secp384r1mlkem1024":                       {name: cbomAlgorithmTLSP384MLKEM1024, primitive: PrimitiveCombiner, parameter: string(cbomAlgorithmTLSP384MLKEM1024), curve: cbomCurveNISTP384, levelPresent: true, level: 5, parts: []cbomAlgorithmName{cbomAlgorithmECDHP384, cbomAlgorithmMLKEM1024}},
		"mlkem768x25519-sha256":                    {name: cbomAlgorithmSSHMLKEM768X25519, primitive: PrimitiveCombiner, parameter: string(cbomAlgorithmSSHMLKEM768X25519), curve: cbomCurveOtherCurve25519, levelPresent: true, level: 3, parts: []cbomAlgorithmName{cbomAlgorithmX25519, cbomAlgorithmMLKEM768}},
		"mlkem768nistp256-sha256":                  {name: cbomAlgorithmSSHMLKEM768P256, primitive: PrimitiveCombiner, parameter: string(cbomAlgorithmSSHMLKEM768P256), curve: cbomCurveNISTP256, levelPresent: true, level: 3, parts: []cbomAlgorithmName{cbomAlgorithmECDHP256, cbomAlgorithmMLKEM768}},
		"sntrup761x25519-sha512":                   {name: cbomAlgorithmSSHSNTRUPX25519, primitive: PrimitiveCombiner, parameter: string(cbomAlgorithmSSHSNTRUPX25519), curve: cbomCurveOtherCurve25519, levelPresent: false, parts: []cbomAlgorithmName{cbomAlgorithmSntrup761, cbomAlgorithmX25519}},
		"sntrup761x25519-sha512@openssh.com":       {name: cbomAlgorithmSSHSNTRUPX25519, primitive: PrimitiveCombiner, parameter: string(cbomAlgorithmSSHSNTRUPX25519), curve: cbomCurveOtherCurve25519, levelPresent: false, parts: []cbomAlgorithmName{cbomAlgorithmSntrup761, cbomAlgorithmX25519}},
		"diffie-hellman-group1-sha1":               {name: cbomAlgorithmDHGroup1, primitive: PrimitiveKeyAgree, parameter: string(cbomAlgorithmDHGroup1), levelPresent: true, level: 0},
		"diffie-hellman-group14-sha1":              {name: cbomAlgorithmDHGroup14, primitive: PrimitiveKeyAgree, parameter: string(cbomAlgorithmDHGroup14), levelPresent: true, level: 0},
		"diffie-hellman-group14-sha256":            {name: cbomAlgorithmDHGroup14, primitive: PrimitiveKeyAgree, parameter: string(cbomAlgorithmDHGroup14), levelPresent: true, level: 0},
		"diffie-hellman-group15-sha512":            {name: cbomAlgorithmDHGroup15, primitive: PrimitiveKeyAgree, parameter: string(cbomAlgorithmDHGroup15), levelPresent: true, level: 0},
		"diffie-hellman-group16-sha512":            {name: cbomAlgorithmDHGroup16, primitive: PrimitiveKeyAgree, parameter: string(cbomAlgorithmDHGroup16), levelPresent: true, level: 0},
		"diffie-hellman-group17-sha512":            {name: cbomAlgorithmDHGroup17, primitive: PrimitiveKeyAgree, parameter: string(cbomAlgorithmDHGroup17), levelPresent: true, level: 0},
		"diffie-hellman-group18-sha512":            {name: cbomAlgorithmDHGroup18, primitive: PrimitiveKeyAgree, parameter: string(cbomAlgorithmDHGroup18), levelPresent: true, level: 0},
		"diffie-hellman-group-exchange-sha1":       {name: cbomAlgorithmDHGroupExchange, primitive: PrimitiveKeyAgree, parameter: string(cbomAlgorithmDHGroupExchange), levelPresent: true, level: 0},
		"diffie-hellman-group-exchange-sha256":     {name: cbomAlgorithmDHGroupExchange, primitive: PrimitiveKeyAgree, parameter: string(cbomAlgorithmDHGroupExchange), levelPresent: true, level: 0},
	}
	matches := func(got cbomAlgorithmSpec, want expected) bool {
		return got.name == want.name && got.primitive == want.primitive && got.curve == want.curve && got.oid == want.oid && got.parameter == want.parameter && got.hasNISTLevel == want.levelPresent && got.nistLevel == want.level && reflect.DeepEqual(got.parts, want.parts)
	}
	for input, want := range tests {
		t.Run(input, func(t *testing.T) {
			got, ok := cbomAlgorithmFor(input)
			if !ok {
				t.Fatalf("cbomAlgorithmFor(%q) dropped known algorithm", input)
			}
			if !matches(got, want) {
				t.Fatalf("cbomAlgorithmFor(%q) = %#v; want %#v", input, got, want)
			}
		})
	}
	plantedECDSASwap := cbomAlgorithms[cbomAlgorithmECDHP384]
	if matches(plantedECDSASwap, tests["ECDSA P-384"]) {
		t.Fatal("literal mapping check accepted a planted ECDSA P-384 to ECDH P-384 swap")
	}
	for input := range cbomAlgorithmAliases {
		if _, covered := tests[input]; !covered {
			t.Errorf("literal algorithm mapping table missing alias %q", input)
		}
	}
	for _, input := range []string{"ext-info-c", "kex-strict-s-v00@openssh.com", "not-a-crypto-algorithm"} {
		if _, ok := cbomAlgorithmFor(input); ok {
			t.Errorf("unknown algorithm %q accepted", input)
		}
	}
}

func TestCBOMSignatureAlgorithmMapping(t *testing.T) {
	tests := map[string]struct {
		name cbomAlgorithmName
		oid  string
	}{
		"ecdsa-sha256": {cbomAlgorithmECDSAWithSHA256, "1.2.840.10045.4.3.2"},
		"ecdsa-sha384": {cbomAlgorithmECDSAWithSHA384, "1.2.840.10045.4.3.3"},
		"ecdsa-sha512": {cbomAlgorithmECDSAWithSHA512, "1.2.840.10045.4.3.4"},
		"sha256-rsa":   {cbomAlgorithmRSAWithSHA256, "1.2.840.113549.1.1.11"},
		"sha384-rsa":   {cbomAlgorithmRSAWithSHA384, "1.2.840.113549.1.1.12"},
		"sha512-rsa":   {cbomAlgorithmRSAWithSHA512, "1.2.840.113549.1.1.13"},
		"pureed25519":  {cbomAlgorithmEd25519, "1.3.101.112"},
	}
	for input, want := range tests {
		got, ok := cbomSignatureAlgorithmFor(input)
		if !ok || got.name != want.name || got.oid != want.oid {
			t.Errorf("signature map %q = %#v, %v; want %#v", input, got, ok, want)
		}
	}
	for input := range cbomSignatureAlgorithmAliases {
		if _, covered := tests[input]; !covered {
			t.Errorf("literal signature mapping table missing alias %q", input)
		}
	}
	if _, ok := cbomSignatureAlgorithmFor("unknown-signature"); ok {
		t.Fatal("unknown signature accepted")
	}
}

func TestCBOMMLKEM512CarriesCSOROIDAndNISTLevel(t *testing.T) {
	o := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: string(cbomAlgorithmMLKEM512)}}
	bom := cbomForTest(t, Target{ID: "tls://server.example:443", Tool: catalog.ToolTLS, Name: "server.example", Observations: Observations{TLS: o}})
	for _, component := range cbomComponents(bom) {
		if component["name"] != string(cbomAlgorithmMLKEM512) {
			continue
		}
		properties := component["cryptoProperties"].(map[string]any)
		algorithm := properties["algorithmProperties"].(map[string]any)
		if properties["oid"] != "2.16.840.1.101.3.4.4.1" || algorithm["nistQuantumSecurityLevel"] != float64(1) {
			t.Fatalf("ML-KEM-512 asset = %#v", component)
		}
		return
	}
	t.Fatal("ML-KEM-512 asset missing")
}

func TestCBOMMLDSALeafCarriesCSOROIDAndNISTLevel(t *testing.T) {
	o := tlsprobe.Observation{Baseline: tlsprobe.Baseline{Result: tlsprobe.Accepted, Version: tlsprobe.TLSVersion13, SelectedGroup: string(cbomAlgorithmX25519)}, Leaf: &tlsprobe.Leaf{KeyAlgorithm: string(cbomAlgorithmMLDSA65)}}
	bom := cbomForTest(t, Target{ID: "tls://server.example:443", Tool: catalog.ToolTLS, Name: "server.example", Observations: Observations{TLS: o}})
	for _, component := range cbomComponents(bom) {
		if component["name"] != string(cbomAlgorithmMLDSA65) {
			continue
		}
		properties := component["cryptoProperties"].(map[string]any)
		algorithm := properties["algorithmProperties"].(map[string]any)
		if properties["oid"] != "2.16.840.1.101.3.4.3.18" || algorithm["nistQuantumSecurityLevel"] != float64(3) {
			t.Fatalf("ML-DSA-65 asset = %#v", component)
		}
		return
	}
	t.Fatal("ML-DSA-65 leaf asset missing")
}
