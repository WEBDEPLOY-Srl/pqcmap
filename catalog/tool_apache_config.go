// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	ToolIDs = append(ToolIDs, ToolApacheConfig)
	Register(Tool{ID: ToolApacheConfig, Name: "Apache HTTP Server TLS configuration", Kind: KindLocal, Checks: tlsConfChecks(), Detection: Detection{Scheme: AuditScheme(ToolApacheConfig), ConfigFiles: []string{"/etc/apache2/apache2.conf", "/etc/apache2/sites-enabled/*", "/etc/apache2/conf-enabled/*", "/etc/apache2/mods-enabled/ssl.conf", "/etc/httpd/conf/httpd.conf", "/etc/httpd/conf.d/*.conf"}, Roots: []string{ConfigRootApacheDebian(), ConfigRootApacheRHEL(), "/etc/letsencrypt"}, Packages: []string{"apache2", "httpd"}, Binaries: []string{"apache2", "httpd"}}})
}
