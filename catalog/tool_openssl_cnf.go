// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	ToolIDs = append(ToolIDs, ToolOpenSSLCNF)
	Register(Tool{ID: ToolOpenSSLCNF, Name: "OpenSSL system TLS configuration", Kind: KindLocal, Checks: tlsConfChecks(), Detection: Detection{Scheme: AuditScheme(ToolOpenSSLCNF), ConfigFiles: []string{"/etc/ssl/openssl.cnf", ConfigRootOpenSSLBackend(), "/etc/pki/tls/openssl.cnf"}, Roots: []string{"/etc/ssl", "/etc/crypto-policies", "/usr/lib/ssl", "/usr/share/crypto-policies", "/etc/pki/tls"}, Packages: []string{"openssl"}, Binaries: []string{"openssl"}}})
}
