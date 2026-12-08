// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	ToolIDs = append(ToolIDs, ToolHAProxyConfig)
	Register(Tool{ID: ToolHAProxyConfig, Name: "HAProxy TLS configuration", Kind: KindLocal, Checks: tlsConfChecks(), Closes: []CoverageProtocol{ProtocolHAProxyConfig}, Detection: Detection{Scheme: AuditScheme(ToolHAProxyConfig), ConfigFiles: []string{"/etc/haproxy/haproxy.cfg", "/etc/haproxy/conf.d/*.cfg"}, Roots: []string{"/etc/haproxy"}, Packages: []string{string(PackageHAProxy)}, Binaries: []string{string(PackageHAProxy)}}})
}
