// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	ToolIDs = append(ToolIDs, ToolNginxConfig)
	Register(Tool{ID: ToolNginxConfig, Name: "NGINX TLS configuration", Kind: KindLocal, Checks: tlsConfChecks(), Detection: Detection{Scheme: AuditScheme(ToolNginxConfig), ConfigFiles: []string{"/etc/nginx/nginx.conf", "/etc/nginx/conf.d/*.conf", "/etc/nginx/sites-enabled/*"}, Roots: []string{"/etc/nginx", "/usr/share/nginx", "/etc/letsencrypt"}, Packages: []string{string(SourceNginx)}, Binaries: []string{string(SourceNginx)}}})
}
