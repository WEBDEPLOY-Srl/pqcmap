// SPDX-License-Identifier: Apache-2.0

package local

import (
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

type r6TokenForm uint8

const (
	r6Plain r6TokenForm = iota
	r6Quoted
	r6Escaped
	r6Variable
)

type r6Dimension uint8

const (
	r6Activation r6Dimension = iota
	r6Protocols
	r6Groups
	r6DH
)

func TestRound6PlainSubsetOracleMatrix(t *testing.T) {
	for _, tool := range []catalog.ToolID{catalog.ToolNginxConfig, catalog.ToolApacheConfig, catalog.ToolHAProxyConfig, catalog.ToolOpenSSLCNF} {
		t.Run(string(tool), func(t *testing.T) {
			count := 0
			for form := r6Plain; form <= r6Variable; form++ {
				for condition := 0; condition < 4; condition++ {
					for placement := 0; placement < 4; placement++ {
						for dimension := r6Activation; dimension <= r6DH; dimension++ {
							for sibling := oracleWeak; sibling <= oracleStrong; sibling++ {
								caseID := count
								files, entry, want := round6OracleInput(t, tool, form, condition, placement, dimension, sibling, caseID)
								result := runTLSConfFixtureDirect(t, tool, files, entry, catalog.Pragmatic)
								if want == catalog.Error {
									if result.Target == nil || result.Target.Verdict != catalog.Error {
										t.Fatalf("case=%d form=%d condition=%d placement=%d dimension=%d sibling=%d escaped fail-closed verdict: target=%+v", caseID, form, condition, placement, dimension, sibling, result.Target)
									}
								} else if result.Target == nil || result.Target.Verdict == catalog.Error {
									t.Fatalf("case=%d expected plain subset, got error: %+v", caseID, result.Target)
								}
								count++
							}
						}
					}
				}
			}
			if count < 288 {
				t.Fatalf("oracle cases=%d; want >=288", count)
			}
		})
	}
}

func round6OracleInput(t *testing.T, tool catalog.ToolID, form r6TokenForm, condition, placement int, dimension r6Dimension, sibling oracleState, caseID int) (map[string]string, string, catalog.Outcome) {
	files := map[string]string{}
	quotedDHPath := form == r6Quoted && dimension == r6DH && (tool == catalog.ToolNginxConfig || tool == catalog.ToolApacheConfig)
	wantError := form != r6Plain && !quotedDHPath || round6ConditionalUnsafe(tool, condition)
	files[round6DHPath(tool, false)] = dhOraclePEM(t, 2048)
	files[round6DHPath(tool, true)] = dhOraclePEM(t, 3072)
	if tool == catalog.ToolNginxConfig {
		root := "/etc/nginx/nginx.conf"
		primary := round6NginxServer(form, dimension, true)
		peer := round6NginxServer(r6Plain, dimension, false)
		peer = round6ReplaceNginxState(peer, dimension, sibling)
		files[root] = round6PlaceNginx(primary, peer, placement, caseID)
		if placement == 2 || placement == 3 {
			files["/etc/nginx/conf.d/primary-"+itoa(caseID)+".conf"] = primary
		}
		return files, root, round6ExpectedError(wantError)
	}
	if tool == catalog.ToolApacheConfig {
		root := "/etc/apache2/apache2.conf"
		primary := round6ApacheVHost(form, dimension, true)
		peer := round6ApacheVHost(r6Plain, dimension, false)
		peer = round6ReplaceApacheState(peer, dimension, sibling)
		primary = round6WrapApache(primary, condition)
		files[root] = round6PlaceApache(primary, peer, placement, caseID)
		if placement == 2 || placement == 3 {
			files["/etc/apache2/conf-enabled/primary-"+itoa(caseID)+".conf"] = primary
		}
		return files, root, round6ExpectedError(wantError)
	}
	if tool == catalog.ToolHAProxyConfig {
		root := "/etc/haproxy/haproxy.cfg"
		files[root] = round6HAProxyConfig(form, condition, placement, dimension, sibling, caseID)
		return files, root, round6ExpectedError(wantError)
	}
	root := "/etc/ssl/openssl.cnf"
	files[root] = round6OpenSSLConfig(form, placement, dimension, sibling, caseID)
	if placement == 2 || placement == 3 {
		files["/etc/ssl/conf.d/override-"+itoa(caseID)+".cnf"] = round6OpenSSLPeer(dimension, sibling)
	}
	return files, root, round6ExpectedError(wantError)
}

func round6ExpectedError(want bool) catalog.Outcome {
	if want {
		return catalog.Error
	}
	return catalog.Pass
}

func round6ConditionalUnsafe(tool catalog.ToolID, condition int) bool {
	if tool == catalog.ToolApacheConfig {
		return condition == 2 || condition == 3
	}
	if tool == catalog.ToolHAProxyConfig {
		return condition == 2 || condition == 3
	}
	return false
}

func round6Wrap(value string, form r6TokenForm) string {
	switch form {
	case r6Quoted:
		return "\"" + value + "\""
	case r6Escaped:
		return `\` + value
	case r6Variable:
		return "${TLS_VALUE}"
	default:
		return value
	}
}

func round6Value(dimension r6Dimension, weak bool) string {
	switch dimension {
	case r6Protocols:
		if weak {
			return string(catalog.VersionTLS10)
		}
		return string(catalog.VersionTLS13)
	case r6Groups:
		if weak {
			return string(catalog.GroupX25519)
		}
		return string(catalog.GroupX25519MLKEM768) + ":" + string(catalog.GroupP384)
	default:
		return ""
	}
}

func round6DHPath(tool catalog.ToolID, strong bool) string {
	bits := "2048"
	if strong {
		bits = "3072"
	}
	root := "/etc/nginx"
	switch tool {
	case catalog.ToolApacheConfig:
		root = "/etc/apache2"
	case catalog.ToolHAProxyConfig:
		root = "/etc/haproxy"
	case catalog.ToolOpenSSLCNF:
		root = "/etc/ssl"
	}
	return root + "/dh-" + bits + ".pem"
}

func round6NginxDirective(form r6TokenForm, dimension r6Dimension, strong bool) string {
	value := round6Wrap(round6Value(dimension, !strong), form)
	switch dimension {
	case r6Protocols:
		return string(tlsconf.NginxSSLProtocols) + " " + value + ";"
	case r6Groups:
		return string(tlsconf.NginxSSLECDHCurve) + " " + value + ";"
	case r6DH:
		value = round6Wrap(round6DHPath(catalog.ToolNginxConfig, strong), form)
		return string(tlsconf.NginxSSLDHParam) + " " + value + ";"
	default:
		return ""
	}
}

func round6NginxServer(form r6TokenForm, dimension r6Dimension, primary bool) string {
	listen := string(tlsconf.NginxListenerTLS)
	if dimension == r6Activation && primary {
		listen = round6Wrap(string(tlsconf.NginxListenerTLS), form)
	}
	var directives []string
	if dimension == r6Activation {
		directives = append(directives,
			string(tlsconf.NginxSSLProtocols)+" "+string(catalog.VersionTLS13)+";",
			string(tlsconf.NginxSSLECDHCurve)+" "+string(catalog.GroupX25519MLKEM768)+":"+string(catalog.GroupP384)+";",
		)
	} else {
		statement := round6NginxDirective(form, dimension, primary)
		if statement != "" {
			directives = append(directives, statement)
		}
		if dimension != r6Protocols {
			directives = append(directives, string(tlsconf.NginxSSLProtocols)+" "+string(catalog.VersionTLS13)+";")
		}
		if dimension != r6Groups {
			directives = append(directives, string(tlsconf.NginxSSLECDHCurve)+" "+string(catalog.GroupX25519MLKEM768)+":"+string(catalog.GroupP384)+";")
		}
	}
	return "server { listen 443 " + listen + "; " + strings.Join(directives, " ") + " }\n"
}

func round6ReplaceNginxState(server string, dimension r6Dimension, state oracleState) string {
	if dimension == r6Activation {
		return strings.Replace(server, "listen 443 "+string(tlsconf.NginxListenerTLS)+";", "listen 443 "+string(tlsconf.NginxListenerTLS)+";", 1)
	}
	statement := round6NginxDirective(r6Plain, dimension, state == oracleStrong)
	if statement == "" {
		return server
	}
	return strings.Replace(server, " }\n", " "+statement+" }\n", 1)
}

func round6PlaceNginx(primary, peer string, placement, caseID int) string {
	var body strings.Builder
	body.WriteString(string(tlsconf.NginxBlockHTTP) + " {\n")
	if placement == 2 {
		body.WriteString("include /etc/nginx/conf.d/primary-" + itoa(caseID) + ".conf;\n")
	} else if placement == 3 {
		body.WriteString(peer)
		body.WriteString("include /etc/nginx/conf.d/primary-" + itoa(caseID) + ".conf;\n")
	} else if placement == 0 {
		body.WriteString(primary)
		body.WriteString(peer)
	} else {
		body.WriteString(peer)
		body.WriteString(primary)
	}
	body.WriteString("}\n# oracle case " + itoa(caseID) + "\n")
	return body.String()
}

func round6ApacheDirective(form r6TokenForm, dimension r6Dimension, strong bool) string {
	value := round6Wrap(round6Value(dimension, !strong), form)
	switch dimension {
	case r6Protocols:
		return string(tlsconf.ApacheSSLProtocol) + " -all +" + value + "\n"
	case r6Groups:
		return string(tlsconf.ApacheSSLOpenSSLConfCmd) + " " + string(tlsconf.ApacheCommandGroups) + " " + value + "\n"
	case r6DH:
		path := "/etc/apache2/dh-3072.pem"
		if !strong {
			path = "/etc/apache2/dh-2048.pem"
		}
		return string(tlsconf.ApacheSSLOpenSSLConfCmd) + " " + string(tlsconf.ApacheCommandDHParameters) + " " + round6Wrap(path, form) + "\n"
	default:
		return ""
	}
}

func round6ApacheVHost(form r6TokenForm, dimension r6Dimension, primary bool) string {
	engine := string(tlsconf.ApacheValueOn)
	if dimension == r6Activation && primary {
		engine = round6Wrap(engine, form)
	}
	var directives []string
	directives = append(directives, string(tlsconf.ApacheSSLEngine)+" "+engine+"\n")
	if dimension == r6Activation {
		directives = append(directives,
			string(tlsconf.ApacheSSLProtocol)+" -all +"+string(catalog.VersionTLS13)+"\n",
			string(tlsconf.ApacheSSLOpenSSLConfCmd)+" "+string(tlsconf.ApacheCommandGroups)+" "+string(catalog.GroupX25519MLKEM768)+":"+string(catalog.GroupP384)+"\n",
		)
	} else {
		directives = append(directives, round6ApacheDirective(form, dimension, primary))
		if dimension != r6Protocols {
			directives = append(directives, string(tlsconf.ApacheSSLProtocol)+" -all +"+string(catalog.VersionTLS13)+"\n")
		}
		if dimension != r6Groups {
			directives = append(directives, string(tlsconf.ApacheSSLOpenSSLConfCmd)+" "+string(tlsconf.ApacheCommandGroups)+" "+string(catalog.GroupX25519MLKEM768)+":"+string(catalog.GroupP384)+"\n")
		}
	}
	return "<" + string(tlsconf.ApacheTagVirtualHost) + " *:443>\n" + strings.Join(directives, "") + "</" + string(tlsconf.ApacheTagVirtualHost) + ">\n"
}

func round6ReplaceApacheState(vhost string, dimension r6Dimension, state oracleState) string {
	if dimension == r6Activation {
		return vhost
	}
	return strings.Replace(vhost, "</"+string(tlsconf.ApacheTagVirtualHost)+">", round6ApacheDirective(r6Plain, dimension, state == oracleStrong)+"</"+string(tlsconf.ApacheTagVirtualHost)+">", 1)
}

func round6WrapApache(vhost string, condition int) string {
	switch condition {
	case 1:
		return "<" + string(tlsconf.ApacheTagIfModule) + " " + string(tlsconf.ApacheModuleModSSL) + ">\n" + vhost + "</" + string(tlsconf.ApacheTagIfModule) + ">\n"
	case 2:
		return "<" + string(tlsconf.ApacheTagIfDefine) + " ACTIVE>\n" + vhost + "</" + string(tlsconf.ApacheTagIfDefine) + ">\n"
	case 3:
		return "<" + string(tlsconf.ApacheTagIfModule) + " mod_rewrite.c>\n" + vhost + "</" + string(tlsconf.ApacheTagIfModule) + ">\n"
	default:
		return vhost
	}
}

func round6PlaceApache(primary, peer string, placement, caseID int) string {
	var body strings.Builder
	switch placement {
	case 0:
		body.WriteString(primary + peer)
	case 1:
		body.WriteString(peer + primary)
	case 2:
		body.WriteString("Include /etc/apache2/conf-enabled/primary-" + itoa(caseID) + ".conf\n" + peer)
	case 3:
		body.WriteString(peer + "Include /etc/apache2/conf-enabled/primary-" + itoa(caseID) + ".conf\n")
	}
	body.WriteString("# oracle case " + itoa(caseID) + "\n")
	return body.String()
}

func round6HAProxyConfig(form r6TokenForm, condition, sectionAxis int, dimension r6Dimension, sibling oracleState, caseID int) string {
	var body strings.Builder
	if sectionAxis == 0 {
		body.WriteString("global\n")
		if dimension != r6Activation {
			body.WriteString(round6HAProxyConditional(round6HAProxyGradeLine(form, dimension, true, oracleStrong, false), condition))
		}
	}
	if sectionAxis == 1 {
		body.WriteString("defaults\n")
		if dimension != r6Activation {
			body.WriteString(round6HAProxyConditional(round6HAProxyGradeLine(form, dimension, true, oracleStrong, false), condition))
		}
	}
	primarySection := string(tlsconf.HAProxySectionFrontend)
	if sectionAxis == 2 || sectionAxis == 3 {
		body.WriteString(primarySection + " primary\n")
		if dimension != r6Activation && sectionAxis == 2 {
			line := round6HAProxyGradeLine(form, dimension, true, oracleStrong, false)
			body.WriteString(round6HAProxyConditional(line, condition))
		}
	} else {
		body.WriteString(primarySection + " primary\n")
	}
	primaryBind := round6HAProxyBind(form, dimension, true, oracleStrong, sectionAxis == 3)
	if dimension == r6Activation || sectionAxis == 3 {
		primaryBind = round6HAProxyConditional(primaryBind, condition)
	}
	body.WriteString(primaryBind)
	body.WriteString(string(tlsconf.HAProxySectionFrontend) + " sibling\n")
	peerLine := round6HAProxyGradeLine(r6Plain, dimension, false, sibling, false)
	if dimension != r6Activation && peerLine != "" {
		body.WriteString(peerLine)
	}
	body.WriteString(round6HAProxyBind(r6Plain, dimension, false, sibling, true))
	body.WriteString("# oracle case " + itoa(caseID) + "\n")
	return body.String()
}

func round6HAProxyGradeLine(form r6TokenForm, dimension r6Dimension, primary bool, state oracleState, bindOption bool) string {
	value := round6Value(dimension, state == oracleWeak)
	if dimension == r6DH {
		value = round6DHPath(catalog.ToolHAProxyConfig, state == oracleStrong)
	}
	value = round6Wrap(value, form)
	switch dimension {
	case r6Protocols:
		if bindOption {
			return ""
		}
		return string(tlsconf.HAProxySSLDefaultBindOptions) + " ssl-min-ver " + value + "\n"
	case r6Groups:
		if bindOption {
			return ""
		}
		return string(tlsconf.HAProxySSLDefaultBindCurves) + " " + value + "\n"
	case r6DH:
		return string(tlsconf.HAProxyDHParamFile) + " " + value + "\n"
	default:
		return ""
	}
}

func round6HAProxyBind(form r6TokenForm, dimension r6Dimension, primary bool, state oracleState, bindLevel bool) string {
	bind := " bind :443"
	if !primary {
		bind = " bind :8443"
	}
	bind += " " + string(tlsconf.HAProxyKeywordSSL)
	if dimension == r6Activation && primary {
		bind = strings.TrimSuffix(bind, string(tlsconf.HAProxyKeywordSSL)) + round6Wrap(string(tlsconf.HAProxyKeywordSSL), form)
	}
	if bindLevel && dimension != r6Activation && state != oracleAbsent {
		value := round6Wrap(round6Value(dimension, state == oracleWeak), form)
		switch dimension {
		case r6Protocols:
			bind += " ssl-min-ver " + value
		case r6Groups:
			bind += " curves " + value
		case r6DH:
			return round6HAProxyGradeLine(form, dimension, primary, state, false) + bind + "\n"
		}
	}
	return bind + "\n"
}

func round6HAProxyConditional(statement string, condition int) string {
	if condition < 2 {
		return statement
	}
	if condition == 2 {
		return string(tlsconf.HAProxyConditionalIf) + " 0\n" + statement + string(tlsconf.HAProxyConditionalEndIf) + "\n"
	}
	return string(tlsconf.HAProxyConditionalIf) + " 0\n" + string(tlsconf.HAProxyConditionalElse) + "\n" + statement + string(tlsconf.HAProxyConditionalEndIf) + "\n"
}

func round6OpenSSLConfig(form r6TokenForm, placement int, dimension r6Dimension, sibling oracleState, caseID int) string {
	activationValue := round6Wrap("tlsconf_default", form)
	body := "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = " + activationValue + "\n[tlsconf_default]\n"
	if dimension == r6Activation {
		body += "MinProtocol = " + string(catalog.VersionTLS13) + "\nGroups = " + string(catalog.GroupX25519MLKEM768) + ":" + string(catalog.GroupP384) + "\n"
		return body + "# oracle case " + itoa(caseID) + "\n"
	}
	primary := round6OpenSSLGrade(form, dimension, oracleStrong)
	peer := round6OpenSSLGrade(r6Plain, dimension, sibling)
	if placement == 0 {
		body += peer + primary
	} else if placement == 1 {
		body += primary + peer
	} else {
		include := ".include /etc/ssl/conf.d/override-" + itoa(caseID) + ".cnf\n"
		if placement == 2 {
			body += include + primary
		} else {
			body += primary + include
		}
	}
	return body + "# oracle case " + itoa(caseID) + "\n"
}

func round6OpenSSLGrade(form r6TokenForm, dimension r6Dimension, state oracleState) string {
	value := round6Wrap(round6Value(dimension, state == oracleWeak), form)
	switch dimension {
	case r6Protocols:
		return string(tlsconf.OpenSSLMinProtocol) + " = " + value + "\n"
	case r6Groups:
		return string(tlsconf.OpenSSLGroups) + " = " + value + "\n"
	case r6DH:
		return string(tlsconf.OpenSSLDHParameters) + " = " + round6Wrap(round6DHPath(catalog.ToolOpenSSLCNF, state == oracleStrong), form) + "\n"
	default:
		return ""
	}
}

func round6OpenSSLPeer(dimension r6Dimension, state oracleState) string {
	return round6OpenSSLGrade(r6Plain, dimension, state)
}
