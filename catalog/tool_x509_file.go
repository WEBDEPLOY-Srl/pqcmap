// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	Register(Tool{ID: ToolX509File, Name: "X.509 certificate file", Kind: KindLocal,
		Checks: []Check{tlsCert.With()},
		Detection: Detection{
			Scheme:   AuditScheme(ToolX509File),
			STARTTLS: UpgradeNone,
			RootOnly: []string{
				"/etc/letsencrypt/live/*/cert.pem",
				"/etc/ssl/private/*",
				"/var/lib/caddy/.local/share/caddy/certificates/*/*/*.crt",
			},
			Roots: []string{"/etc/letsencrypt", "/etc/ssl", "/etc/nginx", "/etc/pki", ConfigRootApacheDebian(), ConfigRootApacheRHEL(), "/etc/haproxy", "/etc/caddy", "/var/lib/caddy", "/etc/ssh", "/etc/postfix", "/etc/dovecot", "/etc/openvpn"},
		}})
}
