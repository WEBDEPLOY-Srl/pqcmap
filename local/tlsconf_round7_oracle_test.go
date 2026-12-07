// SPDX-License-Identifier: Apache-2.0

package local

import (
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

type r7KeywordForm uint8

const (
	r7Plain r7KeywordForm = iota
	r7Quoted
	r7Escaped
	r7CaseVariant
)

func TestRound7CanonicalKeywordOracleMatrix(t *testing.T) {
	for _, tool := range []catalog.ToolID{catalog.ToolNginxConfig, catalog.ToolApacheConfig, catalog.ToolHAProxyConfig, catalog.ToolOpenSSLCNF} {
		t.Run(string(tool), func(t *testing.T) {
			count := 0
			for keywordForm := r7Plain; keywordForm <= r7CaseVariant; keywordForm++ {
				for condition := 0; condition < 4; condition++ {
					for placement := 0; placement < 4; placement++ {
						for dimension := r6Activation; dimension <= r6DH; dimension++ {
							for sibling := oracleWeak; sibling <= oracleStrong; sibling++ {
								caseID := count
								files, entry := round7KeywordConfig(t, tool, keywordForm, condition, placement, dimension, sibling, caseID)
								result := runTLSConfFixtureDirect(t, tool, files, entry, catalog.Pragmatic)
								wantError := keywordForm == r7Quoted || keywordForm == r7Escaped || round6ConditionalUnsafe(tool, condition) || tool == catalog.ToolNginxConfig && keywordForm == r7CaseVariant && dimension != r6Activation
								if wantError && (result.Target == nil || result.Target.Verdict != catalog.Error) {
									t.Fatalf("case=%d keyword=%d condition=%d placement=%d dimension=%d sibling=%d expected error; target=%+v", caseID, keywordForm, condition, placement, dimension, sibling, result.Target)
								}
								if !wantError && (result.Target == nil || result.Target.Verdict == catalog.Error) {
									t.Fatalf("case=%d keyword=%d condition=%d placement=%d dimension=%d sibling=%d unexpected error; target=%+v", caseID, keywordForm, condition, placement, dimension, sibling, result.Target)
								}
								count++
							}
						}
					}
				}
			}
			if count < 288 {
				t.Fatalf("keyword oracle cases=%d; want >=288", count)
			}
		})
	}
}

func round7Keyword(raw string, form r7KeywordForm) string {
	switch form {
	case r7Quoted:
		return "\"" + raw + "\""
	case r7Escaped:
		if len(raw) < 2 {
			return `\` + raw
		}
		return raw[:2] + `\` + raw[2:]
	case r7CaseVariant:
		return strings.ToUpper(raw)
	default:
		return raw
	}
}

func round7KeywordConfig(t *testing.T, tool catalog.ToolID, form r7KeywordForm, condition, placement int, dimension r6Dimension, sibling oracleState, caseID int) (map[string]string, string) {
	files := map[string]string{}
	addDH := func(prefix string) {
		files[prefix+"/dh-2048.pem"] = dhOraclePEM(t, 2048)
		files[prefix+"/dh-3072.pem"] = dhOraclePEM(t, 3072)
	}
	switch tool {
	case catalog.ToolNginxConfig:
		root := "/etc/nginx/nginx.conf"
		addDH("/etc/nginx")
		listenKey := round7Keyword(string(tlsconf.NginxListen), form)
		primary := round7NginxPrimary(listenKey, form, dimension)
		peer := round7NginxPeer(dimension, sibling)
		files[root] = round6PlaceNginx(primary, peer, placement, caseID)
		if placement == 2 || placement == 3 {
			files["/etc/nginx/conf.d/primary-"+itoa(caseID)+".conf"] = primary
		}
		return files, root
	case catalog.ToolApacheConfig:
		root := "/etc/apache2/apache2.conf"
		addDH("/etc/apache2")
		primary := round7ApachePrimary(form, dimension)
		peer := round7ApachePeer(dimension, sibling)
		primary = round6WrapApache(primary, condition)
		files[root] = round6PlaceApache(primary, peer, placement, caseID)
		if placement == 2 || placement == 3 {
			files["/etc/apache2/conf-enabled/primary-"+itoa(caseID)+".conf"] = primary
		}
		return files, root
	case catalog.ToolHAProxyConfig:
		root := "/etc/haproxy/haproxy.cfg"
		addDH("/etc/haproxy")
		files[root] = round7HAProxyConfig(form, condition, placement, dimension, sibling, caseID)
		return files, root
	default:
		root := "/etc/ssl/openssl.cnf"
		addDH("/etc/ssl")
		files[root] = round7OpenSSLConfig(form, placement, dimension, sibling, caseID)
		if placement == 2 || placement == 3 {
			files["/etc/ssl/conf.d/override-"+itoa(caseID)+".cnf"] = round7OpenSSLPeer(dimension, sibling)
		}
		return files, root
	}
}

func round7NginxPrimary(keyword string, form r7KeywordForm, dimension r6Dimension) string {
	if dimension == r6Activation {
		return "server { " + keyword + " 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; }\n"
	}
	line := round6NginxDirective(r6Plain, dimension, true)
	line = round7KeywordInLine(line, form)
	return "server { listen 443 ssl; " + line + " ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; }\n"
}

func round7NginxPeer(dimension r6Dimension, sibling oracleState) string {
	server := round6NginxServer(r6Plain, dimension, false)
	return round6ReplaceNginxState(server, dimension, sibling)
}

func round7ApachePrimary(form r7KeywordForm, dimension r6Dimension) string {
	if dimension == r6Activation {
		key := round7Keyword(string(tlsconf.ApacheSSLEngine), form)
		return "<VirtualHost *:443>\n" + key + " on\nSSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"
	}
	line := round6ApacheDirective(r6Plain, dimension, true)
	line = round7KeywordInLine(line, form)
	return "<VirtualHost *:443>\nSSLEngine on\n" + line + "SSLProtocol -all +TLSv1.3\nSSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n"
}

func round7ApachePeer(dimension r6Dimension, sibling oracleState) string {
	peer := round6ApacheVHost(r6Plain, dimension, false)
	return round6ReplaceApacheState(peer, dimension, sibling)
}

func round7KeywordInLine(line string, form r7KeywordForm) string {
	suffix := ""
	if strings.HasSuffix(line, "\n") {
		suffix = "\n"
		line = strings.TrimSuffix(line, "\n")
	}
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return line + suffix
	}
	fields[0] = round7Keyword(fields[0], form)
	return strings.Join(fields, " ") + suffix
}

func round7HAProxyConfig(form r7KeywordForm, condition, sectionAxis int, dimension r6Dimension, sibling oracleState, caseID int) string {
	section := string(tlsconf.HAProxySectionGlobal)
	primarySection := string(tlsconf.HAProxySectionFrontend)
	if sectionAxis == 1 {
		section = string(tlsconf.HAProxySectionDefaults)
	}
	var body strings.Builder
	if sectionAxis <= 1 {
		body.WriteString(section + "\n")
	}
	if dimension != r6Activation && sectionAxis <= 1 {
		line := round7HAProxyGradeLine(dimension, sibling, form, sectionAxis)
		body.WriteString(round6HAProxyConditional(line, condition))
	}
	body.WriteString(primarySection + " primary\n")
	if sectionAxis == 2 && dimension != r6Activation {
		body.WriteString(round6HAProxyConditional(round7HAProxyGradeLine(dimension, sibling, form, sectionAxis), condition))
	}
	if sectionAxis == 3 && dimension == r6DH {
		body.WriteString(round6HAProxyConditional(round7HAProxyGradeLine(dimension, sibling, form, sectionAxis), condition))
	}
	bindKey := round7Keyword(string(tlsconf.HAProxyKeywordBind), form)
	if dimension == r6Activation {
		body.WriteString(round6HAProxyConditional(bindKey+" :443 ssl\n", condition))
	} else if sectionAxis == 3 {
		body.WriteString(round6HAProxyConditional(bindKey+" :443 ssl "+round7HAProxyBindOption(dimension, form, oracleStrong)+"\n", condition))
	} else {
		body.WriteString(bindKey + " :443 ssl\n")
	}
	body.WriteString(string(tlsconf.HAProxySectionFrontend) + " peer\n")
	body.WriteString(string(tlsconf.HAProxyKeywordBind) + " :8443 ssl " + round7HAProxyBindOption(dimension, r7Plain, sibling) + "\n")
	body.WriteString("# oracle case " + itoa(caseID) + "\n")
	return body.String()
}

func round7HAProxyGradeLine(dimension r6Dimension, sibling oracleState, form r7KeywordForm, sectionAxis int) string {
	if dimension == r6DH {
		key := round7Keyword(string(tlsconf.HAProxyDHParamFile), form)
		return key + " " + round6DHPath(catalog.ToolHAProxyConfig, true) + "\n"
	}
	if dimension == r6Protocols {
		if sectionAxis >= 2 {
			return round7Keyword(string(tlsconf.HAProxySSLMinVer), form) + " " + string(catalog.VersionTLS13) + "\n"
		}
		return round7Keyword(string(tlsconf.HAProxySSLDefaultBindOptions), form) + " ssl-min-ver " + string(catalog.VersionTLS13) + "\n"
	}
	if dimension == r6Groups {
		if sectionAxis >= 2 {
			return round7Keyword(string(tlsconf.HAProxySSLDefaultBindCurves), form) + " " + string(catalog.GroupX25519MLKEM768) + ":" + string(catalog.GroupP384) + "\n"
		}
		return round7Keyword(string(tlsconf.HAProxySSLDefaultBindCurves), form) + " " + string(catalog.GroupX25519MLKEM768) + ":" + string(catalog.GroupP384) + "\n"
	}
	_ = sibling
	return ""
}

func round7HAProxyBindOption(dimension r6Dimension, form r7KeywordForm, state oracleState) string {
	if dimension == r6Protocols {
		return round7Keyword(string(tlsconf.HAProxySSLMinVer), form) + " " + string(catalog.VersionTLS13)
	}
	if dimension == r6Groups {
		return round7Keyword(string(tlsconf.HAProxyKeywordCurves), form) + " " + string(catalog.GroupX25519MLKEM768) + ":" + string(catalog.GroupP384)
	}
	if dimension == r6DH {
		return round7Keyword(string(tlsconf.HAProxyDHParamFile), form) + " " + round6DHPath(catalog.ToolHAProxyConfig, state == oracleStrong)
	}
	return ""
}

func round7OpenSSLConfig(form r7KeywordForm, placement int, dimension r6Dimension, sibling oracleState, caseID int) string {
	root := opensslSystemDefault("")
	if dimension == r6Activation {
		return strings.Replace(root, "system_default = tlsconf_default", round7Keyword(string(tlsconf.OpenSSLSystemDefault), form)+" = tlsconf_default", 1) + "# oracle case " + itoa(caseID) + "\n"
	}
	primary := round7OpenSSLLine(form, dimension, oracleStrong)
	peer := round7OpenSSLLine(r7Plain, dimension, sibling)
	if placement == 0 {
		root += peer + primary
	} else if placement == 1 {
		root += primary + peer
	} else {
		include := ".include /etc/ssl/conf.d/override-" + itoa(caseID) + ".cnf\n"
		if placement == 2 {
			root += include + primary
		} else {
			root += primary + include
		}
	}
	return root + "# oracle case " + itoa(caseID) + "\n"
}

func round7OpenSSLPeer(dimension r6Dimension, sibling oracleState) string {
	return round7OpenSSLLine(r7Plain, dimension, sibling)
}

func round7OpenSSLLine(form r7KeywordForm, dimension r6Dimension, state oracleState) string {
	value := round6Value(dimension, state == oracleWeak)
	key := ""
	switch dimension {
	case r6Protocols:
		key = string(tlsconf.OpenSSLMinProtocol)
	case r6Groups:
		key = string(tlsconf.OpenSSLGroups)
	case r6DH:
		key, value = string(tlsconf.OpenSSLDHParameters), round6DHPath(catalog.ToolOpenSSLCNF, state == oracleStrong)
	}
	return round7Keyword(key, form) + " = " + value + "\n"
}
