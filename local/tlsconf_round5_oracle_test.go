// SPDX-License-Identifier: Apache-2.0

package local

import (
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

type oracleState uint8

const (
	oracleAbsent oracleState = iota
	oracleWeak
	oracleStrong
)

type oracleDimension uint8

const (
	oracleProtocols oracleDimension = iota
	oracleGroups
	oracleDH
	oracleTLSStatus
)

func TestRound5IndependentOracleMatrix(t *testing.T) {
	params := map[string]string{
		"/etc/nginx/dh-2048.pem":   dhOraclePEM(t, 2048),
		"/etc/nginx/dh-3072.pem":   dhOraclePEM(t, 3072),
		"/etc/apache2/dh-2048.pem": dhOraclePEM(t, 2048),
		"/etc/apache2/dh-3072.pem": dhOraclePEM(t, 3072),
		"/etc/haproxy/dh-2048.pem": dhOraclePEM(t, 2048),
		"/etc/haproxy/dh-3072.pem": dhOraclePEM(t, 3072),
	}
	for _, software := range []catalog.ToolID{catalog.ToolNginxConfig, catalog.ToolApacheConfig} {
		t.Run(string(software), func(t *testing.T) {
			count := 0
			for outer := oracleAbsent; outer <= oracleStrong; outer++ {
				for placement := 0; placement < 4; placement++ {
					for contextKind := 0; contextKind < 3; contextKind++ {
						for dimension := oracleProtocols; dimension <= oracleTLSStatus; dimension++ {
							for sibling := oracleWeak; sibling <= oracleStrong; sibling++ {
								caseID := count
								files, entry := oracleConfig(t, software, outer, placement, contextKind, dimension, sibling, caseID, params)
								result := runTLSConfFixtureDirect(t, software, files, entry, catalog.Pragmatic)
								if dimension == oracleTLSStatus {
									assertOracleTLSStatus(t, software, result, outer, sibling, contextKind)
								} else {
									want := oracleDimensionReason(dimension, outer, sibling)
									if !tlsConfHas(result, want) {
										t.Fatalf("case=%d outer=%d placement=%d context=%d dimension=%d sibling=%d want=%s target=%+v", caseID, outer, placement, contextKind, dimension, sibling, want, result.Target)
									}
								}
								count++
							}
						}
					}
				}
			}
			if count < 200 {
				t.Fatalf("oracle matrix has %d cases; want at least 200", count)
			}
		})
	}
	t.Run(string(catalog.ToolHAProxyConfig), func(t *testing.T) {
		count := 0
		for outer := oracleAbsent; outer <= oracleStrong; outer++ {
			for sectionAxis := 0; sectionAxis < 4; sectionAxis++ {
				for contextKind := 0; contextKind < 3; contextKind++ {
					for dimension := oracleProtocols; dimension <= oracleTLSStatus; dimension++ {
						for sibling := oracleWeak; sibling <= oracleStrong; sibling++ {
							caseID := count
							files, entry := haproxyOracleConfig(outer, sectionAxis, contextKind, dimension, sibling, caseID, params)
							result := runTLSConfFixtureDirect(t, catalog.ToolHAProxyConfig, files, entry, catalog.Pragmatic)
							if dimension == oracleTLSStatus {
								wantGraded := 0
								if sectionAxis < 3 || outer == oracleStrong {
									wantGraded++
								}
								if sibling == oracleStrong {
									wantGraded++
								}
								if wantGraded == 0 {
									if result.Target != nil && hasTLSConfGrade(result.Target.Findings) {
										t.Fatalf("case=%d expected no TLS binds, got %+v", caseID, result.Target.Findings)
									}
								} else if result.Target == nil {
									t.Fatalf("case=%d expected %d TLS binds, no target", caseID, wantGraded)
								}
								if result.Target != nil {
									for _, finding := range result.Target.Findings {
										if graded, ok := finding.Observed[string(catalog.EvidenceContextsGraded)].(int); ok && graded != wantGraded {
											t.Fatalf("case=%d TLS graded=%d oracle=%d", caseID, graded, wantGraded)
										}
									}
								}
							} else {
								want := oracleDimensionReason(dimension, outer, sibling)
								if !tlsConfHas(result, want) {
									t.Fatalf("case=%d outer=%d section=%d context=%d dimension=%d sibling=%d want=%s target=%+v", caseID, outer, sectionAxis, contextKind, dimension, sibling, want, result.Target)
								}
							}
							count++
						}
					}
				}
			}
		}
		if count < 200 {
			t.Fatalf("HAProxy oracle matrix has %d cases; want at least 200", count)
		}
	})
}

func oracleConfig(t *testing.T, tool catalog.ToolID, outer oracleState, placement, contextKind int, dimension oracleDimension, sibling oracleState, caseID int, params map[string]string) (map[string]string, string) {
	files := make(map[string]string)
	for name, value := range params {
		files[name] = value
	}
	root := ""
	primary := oracleContext(tool, dimension, oracleAbsent, true)
	peer := oracleContext(tool, dimension, sibling, false)
	outerLine := oracleDirective(tool, dimension, outer, true)
	if tool == catalog.ToolNginxConfig {
		family := string(tlsconf.NginxBlockHTTP)
		if contextKind == 2 && dimension != oracleTLSStatus {
			family = string(tlsconf.NginxBlockStream)
		}
		var body strings.Builder
		body.WriteString(family + " {\n")
		if placement == 0 && outerLine != "" {
			body.WriteString(outerLine)
		}
		if placement == 2 && outerLine != "" {
			body.WriteString("include /etc/nginx/conf.d/outer-" + fmt.Sprint(caseID) + ".conf;\n")
			files["/etc/nginx/conf.d/outer-"+fmt.Sprint(caseID)+".conf"] = outerLine
		}
		if contextKind == 1 {
			body.WriteString("include /etc/nginx/conf.d/primary-" + fmt.Sprint(caseID) + ".conf;\n")
			files["/etc/nginx/conf.d/primary-"+fmt.Sprint(caseID)+".conf"] = primary + "\n"
		} else {
			body.WriteString(primary + "\n")
		}
		body.WriteString(peer + "\n")
		if placement == 1 && outerLine != "" {
			body.WriteString(outerLine)
		}
		if placement == 3 && outerLine != "" {
			body.WriteString("include /etc/nginx/conf.d/outer-" + fmt.Sprint(caseID) + ".conf;\n")
			files["/etc/nginx/conf.d/outer-"+fmt.Sprint(caseID)+".conf"] = outerLine
		}
		body.WriteString("}\n# matrix case " + fmt.Sprint(caseID) + "\n")
		root = body.String()
		files["/etc/nginx/nginx.conf"] = root
		return files, "/etc/nginx/nginx.conf"
	}
	if contextKind == 2 {
		primary = "<IfModule mod_ssl.c>\n" + primary + "\n</IfModule>"
	}
	var body strings.Builder
	if placement == 0 && outerLine != "" {
		body.WriteString(outerLine)
	}
	if placement == 2 && outerLine != "" {
		body.WriteString("Include /etc/apache2/conf-enabled/outer-" + fmt.Sprint(caseID) + ".conf\n")
		files["/etc/apache2/conf-enabled/outer-"+fmt.Sprint(caseID)+".conf"] = outerLine
	}
	if contextKind == 1 {
		body.WriteString("Include /etc/apache2/conf-enabled/primary-" + fmt.Sprint(caseID) + ".conf\n")
		files["/etc/apache2/conf-enabled/primary-"+fmt.Sprint(caseID)+".conf"] = primary + "\n"
	} else {
		body.WriteString(primary + "\n")
	}
	body.WriteString(peer + "\n")
	if placement == 1 && outerLine != "" {
		body.WriteString(outerLine)
	}
	if placement == 3 && outerLine != "" {
		body.WriteString("Include /etc/apache2/conf-enabled/outer-" + fmt.Sprint(caseID) + ".conf\n")
		files["/etc/apache2/conf-enabled/outer-"+fmt.Sprint(caseID)+".conf"] = outerLine
	}
	body.WriteString("# matrix case " + fmt.Sprint(caseID) + "\n")
	files["/etc/apache2/apache2.conf"] = body.String()
	return files, "/etc/apache2/apache2.conf"
}

func oracleContext(tool catalog.ToolID, dimension oracleDimension, state oracleState, primary bool) string {
	if tool == catalog.ToolNginxConfig {
		listen := "listen 443 ssl;\n"
		if dimension == oracleTLSStatus {
			listen = "listen 80;\n"
		}
		return "server {\n" + listen + oracleDirective(tool, dimension, state, primary) + "}\n"
	}
	address := "*:443"
	engine := "SSLEngine on\n"
	if dimension == oracleTLSStatus {
		engine = ""
		if !primary {
			engine = oracleDirective(tool, dimension, state, false)
		}
	}
	return "<VirtualHost " + address + ">\n" + engine + oracleDirective(tool, dimension, state, primary) + "</VirtualHost>\n"
}

func oracleDirective(tool catalog.ToolID, dimension oracleDimension, state oracleState, primary bool) string {
	if state == oracleAbsent {
		if dimension == oracleTLSStatus && !primary {
			if tool == catalog.ToolNginxConfig {
				return "ssl off;\n"
			}
			return "SSLEngine off\n"
		}
		return ""
	}
	weak := state == oracleWeak
	switch dimension {
	case oracleProtocols:
		version := string(catalog.VersionTLS13)
		if weak {
			version = string(catalog.VersionTLS10)
		}
		if tool == catalog.ToolNginxConfig {
			return "ssl_protocols " + version + ";\n"
		}
		return "SSLProtocol -all +" + version + "\n"
	case oracleGroups:
		groups := "X25519MLKEM768:secp384r1"
		if weak {
			groups = "X25519"
		}
		if tool == catalog.ToolNginxConfig {
			return "ssl_ecdh_curve " + groups + ";\n"
		}
		return "SSLOpenSSLConfCmd Groups " + groups + "\n"
	case oracleDH:
		bits := "3072"
		if weak {
			bits = "2048"
		}
		file := "/etc/nginx/dh-" + bits + ".pem"
		if tool == catalog.ToolApacheConfig {
			file = "/etc/apache2/dh-" + bits + ".pem"
			return "SSLOpenSSLConfCmd DHParameters " + file + "\n"
		}
		return "ssl_dhparam " + file + ";\n"
	case oracleTLSStatus:
		if tool == catalog.ToolNginxConfig {
			if weak {
				return "ssl off;\n"
			}
			return "ssl on;\n"
		}
		if weak {
			return "SSLEngine off\n"
		}
		return "SSLEngine on\n"
	default:
		return ""
	}
}

func oracleDimensionReason(dimension oracleDimension, outer, sibling oracleState) catalog.Reason {
	switch dimension {
	case oracleProtocols:
		if outer == oracleWeak || sibling == oracleWeak {
			return catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed
		}
		if outer == oracleAbsent {
			return catalog.ReasonTLSConfProtocolsDefaultAssumed
		}
		return catalog.ReasonTLSConfProtocolsTLS13Only
	case oracleGroups:
		if outer == oracleWeak || sibling == oracleWeak {
			return catalog.ReasonTLSConfGroupsNoHybridListed
		}
		if outer == oracleAbsent {
			return catalog.ReasonTLSConfGroupsDefaultAssumed
		}
		return catalog.ReasonTLSConfGroupsHybridP384Only
	case oracleDH:
		if outer == oracleWeak || sibling == oracleWeak {
			return catalog.ReasonTLSConfDHParamBelow3072
		}
		return catalog.ReasonTLSConfDHParam3072OrMore
	default:
		return ""
	}
}

func assertOracleTLSStatus(t *testing.T, tool catalog.ToolID, result Result, outer, sibling oracleState, contextKind int) {
	wantGraded := 0
	wantSkipped := 0
	if tool == catalog.ToolNginxConfig {
		for _, state := range []oracleState{outer, sibling} {
			if state == oracleStrong {
				wantGraded++
			} else {
				wantSkipped++
			}
		}
	} else {
		for _, state := range []oracleState{outer, outer, sibling} {
			if state == oracleStrong {
				wantGraded++
			} else {
				wantSkipped++
			}
		}
	}
	if result.Target == nil {
		if wantGraded == 0 {
			return
		}
		t.Fatalf("context=%d expected %d TLS contexts; no target", contextKind, wantGraded)
	}
	for _, finding := range result.Target.Findings {
		if graded, ok := finding.Observed[string(catalog.EvidenceContextsGraded)].(int); ok && graded != wantGraded {
			t.Fatalf("context=%d TLS graded count %d; oracle %d", contextKind, graded, wantGraded)
		}
		if skipped, ok := finding.Observed[string(catalog.EvidenceContextsSkippedNonTLS)].(int); ok && skipped != wantSkipped {
			t.Fatalf("context=%d outer=%d sibling=%d TLS skipped count %d; oracle %d; findings=%+v", contextKind, outer, sibling, skipped, wantSkipped, result.Target.Findings)
		}
	}
}

func dhOraclePEM(t *testing.T, bits int) string {
	t.Helper()
	prime := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	prime.Add(prime, big.NewInt(1))
	der, err := asn1.Marshal(struct {
		Prime     *big.Int
		Generator *big.Int
	}{prime, big.NewInt(2)})
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "DH PARAMETERS", Bytes: der}))
}

func haproxyOracleConfig(outer oracleState, sectionAxis, contextKind int, dimension oracleDimension, sibling oracleState, caseID int, params map[string]string) (map[string]string, string) {
	files := make(map[string]string)
	for name, value := range params {
		if strings.HasPrefix(name, "/etc/haproxy/") {
			files[name] = value
		}
	}
	var body strings.Builder
	if sectionAxis == 0 {
		body.WriteString("global\n")
		body.WriteString(haproxyOracleDirective(dimension, outer))
		if dimension == oracleDH {
			body.WriteString(haproxyDHDirective(outer))
		}
	}
	if sectionAxis == 1 {
		body.WriteString("defaults\n")
		body.WriteString(haproxyOracleDirective(dimension, outer))
		if dimension == oracleDH {
			body.WriteString(haproxyDHDirective(outer))
		}
	}
	primarySection, peerSection := string(tlsconf.HAProxySectionFrontend), string(tlsconf.HAProxySectionFrontend)
	if contextKind == 1 {
		primarySection = string(tlsconf.HAProxySectionListen)
	}
	if contextKind == 2 {
		primarySection, peerSection = string(tlsconf.HAProxySectionListen), string(tlsconf.HAProxySectionFrontend)
	}
	body.WriteString(primarySection + " primary\n")
	if sectionAxis == 2 {
		body.WriteString(haproxyOracleDirective(dimension, outer))
		if dimension == oracleDH {
			body.WriteString(haproxyDHDirective(outer))
		}
	}
	if sectionAxis == 3 && dimension == oracleDH {
		body.WriteString(haproxyDHDirective(outer))
	}
	primarySSL := dimension != oracleTLSStatus || sectionAxis < 3 || outer == oracleStrong
	body.WriteString(haproxyBind(443, primarySSL, dimension, outer, sectionAxis == 3))
	body.WriteString(peerSection + " peer\n")
	if dimension == oracleDH {
		body.WriteString(haproxyDHDirective(sibling))
	}
	peerSSL := dimension != oracleTLSStatus || sibling == oracleStrong
	body.WriteString(haproxyBind(8443, peerSSL, dimension, sibling, true))
	body.WriteString("# matrix case " + fmt.Sprint(caseID) + "\n")
	path := "/etc/haproxy/haproxy.cfg"
	files[path] = body.String()
	return files, path
}

func haproxyOracleDirective(dimension oracleDimension, state oracleState) string {
	if state == oracleAbsent {
		return ""
	}
	weak := state == oracleWeak
	switch dimension {
	case oracleProtocols:
		version := string(catalog.VersionTLS13)
		if weak {
			version = string(catalog.VersionTLS10)
		}
		return " ssl-default-bind-options ssl-min-ver " + version + "\n"
	case oracleGroups:
		groups := "X25519MLKEM768:secp384r1"
		if weak {
			groups = "X25519"
		}
		return " ssl-default-bind-curves " + groups + "\n"
	default:
		return ""
	}
}

func haproxyBind(port int, enabled bool, dimension oracleDimension, state oracleState, bindLevel bool) string {
	var line strings.Builder
	line.WriteString(fmt.Sprintf(" bind :%d", port))
	if enabled {
		line.WriteString(" ssl")
	}
	if bindLevel && state != oracleAbsent {
		if dimension == oracleProtocols {
			version := string(catalog.VersionTLS13)
			if state == oracleWeak {
				version = string(catalog.VersionTLS10)
			}
			line.WriteString(" ssl-min-ver " + version)
		} else if dimension == oracleGroups {
			groups := "X25519MLKEM768:secp384r1"
			if state == oracleWeak {
				groups = "X25519"
			}
			line.WriteString(" curves " + groups)
		}
	}
	line.WriteByte('\n')
	return line.String()
}

func haproxyDHDirective(state oracleState) string {
	if state == oracleAbsent {
		return ""
	}
	bits := "3072"
	if state == oracleWeak {
		bits = "2048"
	}
	return " ssl-dh-param-file /etc/haproxy/dh-" + bits + ".pem\n"
}
