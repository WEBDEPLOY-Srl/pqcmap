// SPDX-License-Identifier: Apache-2.0

package local

import (
	"os"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

type realisticGradeExpectation struct {
	verdict         catalog.Outcome
	contextsGraded  int
	contextsSkipped int
	rows            map[catalog.Reason]catalog.Outcome
}

func realisticExpected(verdict catalog.Outcome, graded, skipped int, rows map[catalog.Reason]catalog.Outcome) realisticGradeExpectation {
	return realisticGradeExpectation{verdict: verdict, contextsGraded: graded, contextsSkipped: skipped, rows: rows}
}

func realisticProfilePair(pragmatic, cnsa realisticGradeExpectation) map[catalog.Profile]realisticGradeExpectation {
	return map[catalog.Profile]realisticGradeExpectation{catalog.Pragmatic: pragmatic, catalog.CNSA: cnsa}
}

func reviewRun(t *testing.T, tool catalog.ToolID, files map[string]string, entry string, expected map[catalog.Profile]realisticGradeExpectation) {
	t.Helper()
	dh := dhOraclePEM(t, 2048)
	for k, v := range files {
		if v == "@DH2048" {
			files[k] = dh
		}
	}
	f := newFixture(t, files)
	reviewRunFixture(t, tool, f, entry, expected)
}

func reviewRunFixture(t *testing.T, tool catalog.ToolID, f fixture, entry string, expected map[catalog.Profile]realisticGradeExpectation) {
	t.Helper()
	for _, prof := range []catalog.Profile{catalog.Pragmatic, catalog.CNSA} {
		want, ok := expected[prof]
		if !ok {
			t.Fatalf("missing expected %s grades", prof)
		}
		opt := testOptions(f, 0)
		opt.Path = entry
		opt.Profile = prof
		opt.OpenDir = func(path string, roots []string) (*os.File, []discover.ChainStat, discover.Reason, error) {
			return discover.OpenDirChainUnderRoots(f.base+path, f.roots(roots))
		}
		res := tlsConfRunOptions(tool, opt)
		if res.Target == nil {
			t.Fatalf("%s %s realistic tree returned no target", tool, prof)
		}
		if res.Target.Verdict != want.verdict || len(res.Target.Errors) != 0 || len(res.Unchecked) != 0 {
			t.Fatalf("%s %s verdict=%s errors=%+v unchecked=%+v; want %s and no errors/unchecked", tool, prof, res.Target.Verdict, res.Target.Errors, res.Unchecked, want.verdict)
		}
		gotRows := make(map[catalog.Reason]catalog.Outcome)
		for _, finding := range res.Target.Findings {
			if strings.HasPrefix(string(finding.Reason), "tlsconf.") {
				gotRows[finding.Reason] = finding.Outcome
				if graded, exists := finding.Observed[string(catalog.EvidenceContextsGraded)].(int); exists && graded != want.contextsGraded {
					t.Errorf("%s %s contextsGraded=%d; want %d", tool, prof, graded, want.contextsGraded)
				}
				if skipped, exists := finding.Observed[string(catalog.EvidenceContextsSkippedNonTLS)].(int); exists && skipped != want.contextsSkipped {
					t.Errorf("%s %s contextsSkippedNonTLS=%d; want %d", tool, prof, skipped, want.contextsSkipped)
				}
			}
		}
		if len(gotRows) != len(want.rows) {
			t.Fatalf("%s %s grades=%v; expected=%v", tool, prof, gotRows, want.rows)
		}
		for reason, outcome := range want.rows {
			if gotRows[reason] != outcome {
				t.Errorf("%s %s %s=%s; want %s", tool, prof, reason, gotRows[reason], outcome)
			}
		}
	}
}

const rhelNginx = `user nginx;
worker_processes auto;
error_log /var/log/nginx/error.log;
pid /run/nginx.pid;

# Load dynamic modules. See /usr/share/doc/nginx/README.dynamic.
include /usr/share/nginx/modules/*.conf;

events {
    worker_connections 1024;
}

http {
    log_format  main  '$remote_addr - $remote_user [$time_local] "$request" '
                      '$status $body_bytes_sent "$http_referer" '
                      '"$http_user_agent" "$http_x_forwarded_for"';

    access_log  /var/log/nginx/access.log  main;

    sendfile            on;
    tcp_nopush          on;
    keepalive_timeout   65;
    types_hash_max_size 4096;

    include             /etc/nginx/mime.types;
    default_type        application/octet-stream;

    include /etc/nginx/conf.d/*.conf;

    server {
        listen       80;
        listen       [::]:80;
        server_name  _;
        root         /usr/share/nginx/html;

        include /etc/nginx/default.d/*.conf;

        error_page 404 /404.html;
        location = /404.html {
        }

        error_page 500 502 503 504 /50x.html;
        location = /50x.html {
        }
    }
}
`

const rhelNginxNoModules = `user nginx;
worker_processes auto;
events {
    worker_connections 1024;
}
http {
    log_format  main  '$remote_addr - $remote_user [$time_local] "$request" '
                      '$status $body_bytes_sent "$http_referer" '
                      '"$http_user_agent" "$http_x_forwarded_for"';
    access_log  /var/log/nginx/access.log  main;
    include             /etc/nginx/mime.types;
    default_type        application/octet-stream;
    include /etc/nginx/conf.d/*.conf;
    server {
        listen       80;
        server_name  _;
        include /etc/nginx/default.d/*.conf;
        location = /404.html {
        }
    }
}
`

const rhelSSLConf = `server {
    listen       443 ssl http2;
    listen       [::]:443 ssl http2;
    server_name  app.example.test;
    root         /usr/share/nginx/html;

    ssl_certificate "/etc/pki/nginx/server.crt";
    ssl_certificate_key "/etc/pki/nginx/private/server.key";
    ssl_session_cache shared:SSL:1m;
    ssl_session_timeout  10m;
    ssl_ciphers PROFILE=SYSTEM;
    ssl_prefer_server_ciphers on;

    location / {
        try_files $uri $uri/ /index.php?$query_string;
    }
    location ~ \.php$ {
        fastcgi_pass unix:/run/php-fpm/www.sock;
        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;
        include fastcgi_params;
    }
}
`

const mimeTypes = `types {
    text/html                                        html htm shtml;
    text/css                                         css;
    application/javascript                           js;
    image/svg+xml                                    svg svgz;
}
`

const debianNginx = `user www-data;
worker_processes auto;
pid /run/nginx.pid;
error_log /var/log/nginx/error.log;
include /etc/nginx/modules-enabled/*.conf;

events {
	worker_connections 768;
	# multi_accept on;
}

http {
	sendfile on;
	tcp_nopush on;
	types_hash_max_size 2048;
	# server_tokens off;

	include /etc/nginx/mime.types;
	default_type application/octet-stream;

	##
	# SSL Settings
	##

	ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # Dropping SSLv3, ref: POODLE
	ssl_prefer_server_ciphers on;

	access_log /var/log/nginx/access.log;

	gzip on;
	# gzip_types text/plain text/css application/json application/javascript text/xml application/xml application/xml+rss text/javascript;

	include /etc/nginx/conf.d/*.conf;
	include /etc/nginx/sites-enabled/*;
}
`

const debianDefaultSite = `server {
	listen 80 default_server;
	listen [::]:80 default_server;
	root /var/www/html;
	index index.html index.htm index.nginx-debian.html;
	server_name _;
	location / {
		try_files $uri $uri/ =404;
	}
	#location ~ \.php$ {
	#	include snippets/fastcgi-php.conf;
	#}
}
`

const certbotSite = `server {
    server_name app.example.test www.example.test;
    root /var/www/app;
    index index.php index.html;

    location / {
        try_files $uri $uri/ /index.php?$args;
    }

    location ~ \.php$ {
        include snippets/fastcgi-php.conf;
        fastcgi_pass unix:/run/php/php8.2-fpm.sock;
    }

    add_header Strict-Transport-Security "max-age=31536000" always;

    listen [::]:443 ssl ipv6only=on; # managed by Certbot
    listen 443 ssl; # managed by Certbot
    ssl_certificate /etc/letsencrypt/live/app.example.test/fullchain.pem; # managed by Certbot
    ssl_certificate_key /etc/letsencrypt/live/app.example.test/privkey.pem; # managed by Certbot
    include /etc/letsencrypt/options-ssl-nginx.conf; # managed by Certbot
    ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem; # managed by Certbot
}
server {
    if ($host = www.example.test) {
        return 301 https://$host$request_uri;
    } # managed by Certbot

    if ($host = app.example.test) {
        return 301 https://$host$request_uri;
    } # managed by Certbot

    listen 80;
    listen [::]:80;
    server_name app.example.test www.example.test;
    return 404; # managed by Certbot
}
`

const certbotOptions = `# This file contains important security parameters. If you modify this file
# manually, Certbot will be unable to automatically provide future security
# updates. Instead, Certbot will print and log an error message with a path to
# the up-to-date file that you will need to refer to when manually updating
# this file. Contents follow the Mozilla intermediate template.

ssl_session_cache shared:le_nginx_SSL:10m;
ssl_session_timeout 1440m;
ssl_session_tickets off;

ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;

ssl_ciphers "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384";
`

const fastcgiPHP = `# regex to split $uri to $fastcgi_script_name and $fastcgi_path
fastcgi_split_path_info ^(.+?\.php)(/.*)$;

# Check that the PHP script exists before passing it
try_files $fastcgi_script_name =404;

# Bypass the fact that try_files resets $fastcgi_path_info
# see: https://trac.nginx.org/nginx/ticket/321
set $path_info $fastcgi_path_info;
fastcgi_param PATH_INFO $path_info;

fastcgi_index index.php;
include fastcgi.conf;
`

func TestRound9NginxRealisticTrees(t *testing.T) {
	t.Run("rhel stock with modules include, conf.d ssl.conf", func(t *testing.T) {
		reviewRun(t, catalog.ToolNginxConfig, map[string]string{
			"/etc/nginx/nginx.conf":                    rhelNginx,
			"/etc/nginx/mime.types":                    mimeTypes,
			"/etc/nginx/conf.d/ssl.conf":               rhelSSLConf,
			"/etc/nginx/fastcgi_params":                "fastcgi_param  QUERY_STRING       $query_string;\n",
			"/etc/nginx/default.d/.keep":               "",
			"/usr/share/nginx/modules/mod-stream.conf": "load_module \"/usr/lib64/nginx/modules/ngx_stream_module.so\";\n",
		}, "/etc/nginx/nginx.conf", realisticProfilePair(
			realisticExpected(catalog.Warn, 1, 1, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Warn,
				catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
			}),
			realisticExpected(catalog.Fail, 1, 1, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Fail,
				catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
			}),
		))
	})
	t.Run("rhel without modules include", func(t *testing.T) {
		reviewRun(t, catalog.ToolNginxConfig, map[string]string{
			"/etc/nginx/nginx.conf":      rhelNginxNoModules,
			"/etc/nginx/mime.types":      mimeTypes,
			"/etc/nginx/conf.d/ssl.conf": rhelSSLConf,
			"/etc/nginx/fastcgi_params":  "fastcgi_param  QUERY_STRING       $query_string;\n",
			"/etc/nginx/default.d/.keep": "",
		}, "/etc/nginx/nginx.conf", realisticProfilePair(
			realisticExpected(catalog.Warn, 1, 1, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Warn,
				catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
			}),
			realisticExpected(catalog.Fail, 1, 1, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Fail,
				catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
			}),
		))
	})
	t.Run("debian certbot", func(t *testing.T) {
		reviewRun(t, catalog.ToolNginxConfig, map[string]string{
			"/etc/nginx/nginx.conf":                         debianNginx,
			"/etc/nginx/mime.types":                         mimeTypes,
			"/etc/nginx/modules-enabled/50-mod-stream.conf": "load_module modules/ngx_stream_module.so;\n",
			"/etc/nginx/sites-enabled/default":              debianDefaultSite,
			"/etc/nginx/sites-enabled/app":                  certbotSite,
			"/etc/nginx/snippets/fastcgi-php.conf":          fastcgiPHP,
			"/etc/nginx/fastcgi.conf":                       "fastcgi_param  SCRIPT_FILENAME    $document_root$fastcgi_script_name;\n",
			"/etc/letsencrypt/options-ssl-nginx.conf":       certbotOptions,
			"/etc/letsencrypt/ssl-dhparams.pem":             "@DH2048",
		}, "/etc/nginx/nginx.conf", realisticProfilePair(
			realisticExpected(catalog.Fail, 1, 2, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfDHParamBelow3072:      catalog.Fail,
				catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Warn,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
			realisticExpected(catalog.Fail, 1, 2, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfDHParamBelow3072:      catalog.Fail,
				catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Fail,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
		))
	})
	t.Run("debian certbot http-level 1.3 only plus hybrid", func(t *testing.T) {
		n := strings.Replace(debianNginx, "ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;", "ssl_protocols TLSv1.3;\n\tssl_ecdh_curve X25519MLKEM768:secp384r1;", 1)
		reviewRun(t, catalog.ToolNginxConfig, map[string]string{
			"/etc/nginx/nginx.conf":                n,
			"/etc/nginx/mime.types":                mimeTypes,
			"/etc/nginx/sites-enabled/default":     debianDefaultSite,
			"/etc/nginx/sites-enabled/app":         strings.Replace(strings.Replace(certbotSite, "    include /etc/letsencrypt/options-ssl-nginx.conf; # managed by Certbot\n", "", 1), "    ssl_dhparam /etc/letsencrypt/ssl-dhparams.pem; # managed by Certbot\n", "", 1),
			"/etc/nginx/snippets/fastcgi-php.conf": fastcgiPHP,
			"/etc/nginx/fastcgi.conf":              "fastcgi_param  SCRIPT_FILENAME    $document_root$fastcgi_script_name;\n",
		}, "/etc/nginx/nginx.conf", realisticProfilePair(
			realisticExpected(catalog.Pass, 1, 2, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsHybridP384Only: catalog.Pass,
				catalog.ReasonTLSConfProtocolsTLS13Only:   catalog.Pass,
			}),
			realisticExpected(catalog.Warn, 1, 2, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsHybridP384Only: catalog.Warn,
				catalog.ReasonTLSConfProtocolsTLS13Only:   catalog.Pass,
			}),
		))
	})
}

func TestRound9DebianNginxModuleAndSiteSymlinks(t *testing.T) {
	files := map[string]string{
		"/etc/nginx/nginx.conf":                              "include /etc/nginx/modules-enabled/*.conf;\nevents {}\nhttp {\n ssl_protocols TLSv1.3;\n ssl_ecdh_curve X25519MLKEM768:secp384r1;\n include /etc/nginx/sites-enabled/*;\n}\n",
		"/usr/share/nginx/modules-available/mod-stream.conf": "load_module modules/ngx_stream_module.so;\n",
		"/etc/nginx/sites-available/default":                 "server { listen 443 ssl; }\n",
	}
	f := newFixture(t, files)
	f.symlink(t, f.base+"/usr/share/nginx/modules-available/mod-stream.conf", "/etc/nginx/modules-enabled/50-mod-stream.conf")
	f.symlink(t, "../sites-available/default", "/etc/nginx/sites-enabled/default")
	reviewRunFixture(t, catalog.ToolNginxConfig, f, "/etc/nginx/nginx.conf", realisticProfilePair(
		realisticExpected(catalog.Pass, 1, 0, map[catalog.Reason]catalog.Outcome{
			catalog.ReasonTLSConfGroupsHybridP384Only: catalog.Pass,
			catalog.ReasonTLSConfProtocolsTLS13Only:   catalog.Pass,
		}),
		realisticExpected(catalog.Warn, 1, 0, map[catalog.Reason]catalog.Outcome{
			catalog.ReasonTLSConfGroupsHybridP384Only: catalog.Warn,
			catalog.ReasonTLSConfProtocolsTLS13Only:   catalog.Pass,
		}),
	))
}

func TestRound9NginxCertificatePathDoesNotWithholdInheritedGrades(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	for _, certificatePath := range []string{"\"/etc/pki/nginx/server.crt\"", "$CERTIFICATE_PATH"} {
		t.Run("certificate path", func(t *testing.T) {
			config := "http {\n ssl_protocols TLSv1.3;\n ssl_ecdh_curve X25519MLKEM768:secp384r1;\n server { listen 443 ssl; ssl_certificate " + certificatePath + "; }\n}\n"
			f := newFixture(t, map[string]string{path: config})
			reviewRunFixture(t, catalog.ToolNginxConfig, f, path, realisticProfilePair(
				realisticExpected(catalog.Pass, 1, 0, map[catalog.Reason]catalog.Outcome{
					catalog.ReasonTLSConfGroupsHybridP384Only: catalog.Pass,
					catalog.ReasonTLSConfProtocolsTLS13Only:   catalog.Pass,
				}),
				realisticExpected(catalog.Warn, 1, 0, map[catalog.Reason]catalog.Outcome{
					catalog.ReasonTLSConfGroupsHybridP384Only: catalog.Warn,
					catalog.ReasonTLSConfProtocolsTLS13Only:   catalog.Pass,
				}),
			))
			if certificatePath == "$CERTIFICATE_PATH" {
				observation, _, err := tlsconf.ParseConfigWithState([]byte(config), tlsconf.SoftwareNginx, "", "")
				if err != nil {
					t.Fatal("variable certificate path parse failed")
				}
				for _, context := range observation.Contexts {
					if len(context.CertPaths) != 0 {
						t.Fatal("unresolved certificate path entered the handoff set")
					}
				}
			}
			for _, opened := range *f.opened {
				if opened == "/etc/pki/nginx/server.crt" {
					t.Fatal("certificate-only path reached configuration FileAccess")
				}
			}
		})
	}
}

func TestRound9UnresolvedCertificatePathDoesNotWithholdGradesOrHandoff(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	config := "http {\n ssl_protocols TLSv1.3;\n ssl_ecdh_curve X25519MLKEM768:secp384r1;\n server { listen 443 ssl; ssl_certificate $CERTIFICATE_PATH; }\n}\n"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: config}), path)
	if result.Target == nil || result.Target.Verdict == catalog.Error || len(result.CertificatePaths) != 0 {
		t.Fatalf("path-only issue changed grades or certificate handoff: target=%+v paths=%v", result.Target, result.CertificatePaths)
	}
	if !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
		t.Fatalf("inherited grades missing: %+v", result.Target.Findings)
	}
}

func TestRound9CipherSuiteSettingsAreNonGrading(t *testing.T) {
	cases := []struct {
		name   string
		tool   catalog.ToolID
		path   string
		config string
	}{
		{
			name: "nginx ssl conf command",
			tool: catalog.ToolNginxConfig,
			path: "/etc/nginx/nginx.conf",
			config: "http { server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; " +
				"ssl_conf_command Ciphersuites TLS_AES_128_GCM_SHA256; } }\n",
		},
		{
			name: "apache mod ssl commands",
			tool: catalog.ToolApacheConfig,
			path: "/etc/apache2/apache2.conf",
			config: "<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n" +
				"SSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n" +
				"SSLOpenSSLConfCmd Ciphersuites TLS_AES_128_GCM_SHA256\n" +
				"SSLCipherSuite TLSv1.3\n</VirtualHost>\n",
		},
		{
			name: "haproxy global ciphersuites",
			tool: catalog.ToolHAProxyConfig,
			path: "/etc/haproxy/haproxy.cfg",
			config: "global\n ssl-default-bind-options ssl-min-ver TLSv1.3\n" +
				" ssl-default-bind-curves X25519MLKEM768:secp384r1\n" +
				" ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256\n" +
				"frontend edge\n bind :443 ssl\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := runTLSConfFixtureDirect(t, tc.tool, map[string]string{tc.path: tc.config}, tc.path, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict == catalog.Error {
				t.Fatalf("non-grading ciphersuite setting withheld grades: %+v", result.Target)
			}
			if !tlsConfHas(result, catalog.ReasonTLSConfGroupsHybridP384Only) || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
				t.Fatalf("expected configured hybrid and TLS 1.3 grades: %+v", result.Target.Findings)
			}
		})
	}
}

const debApache2Conf = `DefaultRuntimeDir ${APACHE_RUN_DIR}
PidFile ${APACHE_PID_FILE}
Timeout 300
KeepAlive On
User ${APACHE_RUN_USER}
Group ${APACHE_RUN_GROUP}
HostnameLookups Off
ErrorLog ${APACHE_LOG_DIR}/error.log
LogLevel warn
IncludeOptional mods-enabled/*.load
IncludeOptional mods-enabled/*.conf
Include ports.conf
<Directory />
	Options FollowSymLinks
	AllowOverride None
	Require all denied
</Directory>
<Directory /var/www/>
	Options Indexes FollowSymLinks
	AllowOverride None
	Require all granted
</Directory>
AccessFileName .htaccess
<FilesMatch "^\.ht">
	Require all denied
</FilesMatch>
LogFormat "%v:%p %h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" vhost_combined
LogFormat "%h %l %u %t \"%r\" %>s %O \"%{Referer}i\" \"%{User-Agent}i\"" combined
LogFormat "%h %l %u %t \"%r\" %>s %O" common
IncludeOptional conf-enabled/*.conf
IncludeOptional sites-enabled/*.conf
`

const debPorts = `Listen 80

<IfModule ssl_module>
	Listen 443
</IfModule>

<IfModule mod_gnutls.c>
	Listen 443
</IfModule>
`

const debSSLMod = `<IfModule mod_ssl.c>
	SSLRandomSeed startup builtin
	SSLRandomSeed startup file:/dev/urandom 512
	SSLRandomSeed connect builtin
	SSLRandomSeed connect file:/dev/urandom 512
	AddType application/x-x509-ca-cert .crt
	AddType application/x-pkcs7-crl	.crl
	SSLPassPhraseDialog  exec:/usr/share/apache2/ask-for-passphrase
	SSLSessionCache		shmcb:${APACHE_RUN_DIR}/ssl_scache(512000)
	SSLSessionCacheTimeout  300
	SSLCipherSuite HIGH:!aNULL
	#SSLHonorCipherOrder on
	SSLProtocol all -SSLv3
	#SSLInsecureRenegotiation on
	#SSLStrictSNIVHostCheck On
</IfModule>
`

const debDefaultSSL = `<IfModule mod_ssl.c>
	<VirtualHost _default_:443>
		ServerAdmin webmaster@localhost
		DocumentRoot /var/www/html
		ErrorLog ${APACHE_LOG_DIR}/error.log
		CustomLog ${APACHE_LOG_DIR}/access.log combined
		SSLEngine on
		SSLCertificateFile	/etc/ssl/certs/ssl-cert-snakeoil.pem
		SSLCertificateKeyFile /etc/ssl/private/ssl-cert-snakeoil.key
		<FilesMatch "\.(?:cgi|shtml|phtml|php)$">
				SSLOptions +StdEnvVars
		</FilesMatch>
		<Directory /usr/lib/cgi-bin>
				SSLOptions +StdEnvVars
		</Directory>
	</VirtualHost>
</IfModule>
`

const debDefault000 = `<VirtualHost *:80>
	ServerAdmin webmaster@localhost
	DocumentRoot /var/www/html
	ErrorLog ${APACHE_LOG_DIR}/error.log
	CustomLog ${APACHE_LOG_DIR}/access.log combined
</VirtualHost>
`

const debServeCGI = `<IfModule mod_alias.c>
	<IfModule mod_cgi.c>
		Define ENABLE_USR_LIB_CGI_BIN
	</IfModule>
	<IfModule mod_cgid.c>
		Define ENABLE_USR_LIB_CGI_BIN
	</IfModule>
	<IfDefine ENABLE_USR_LIB_CGI_BIN>
		ScriptAlias /cgi-bin/ /usr/lib/cgi-bin/
		<Directory "/usr/lib/cgi-bin">
			AllowOverride None
			Options +ExecCGI -MultiViews +SymLinksIfOwnerMatch
			Require all granted
		</Directory>
	</IfDefine>
</IfModule>
`

const debSetEnvIf = `<IfModule setenvif_module>
	BrowserMatch "Mozilla/2" nokeepalive
	BrowserMatch "MSIE 4\.0b2;" nokeepalive downgrade-1.0 force-response-1.0
	BrowserMatch "RealPlayer 4\.0" force-response-1.0
	BrowserMatch "Java/1\.0" force-response-1.0
	BrowserMatch "JDK/1\.0" force-response-1.0
</IfModule>
`

const debAutoindex = `<IfModule mod_autoindex.c>
	IndexOptions FancyIndexing VersionSort HTMLTable NameWidth=* DescriptionWidth=* Charset=UTF-8
	AddIconByEncoding (CMP,/icons/compressed.gif) x-compress x-gzip x-bzip2
	AddIconByType (TXT,/icons/text.gif) text/*
	AddIcon /icons/blank.gif ^^BLANKICON^^
	AddIcon /icons/folder.gif ^^DIRECTORY^^
	IndexIgnore .??* *~ *# RCS CVS *,v *,t
	ReadmeName README.html
	HeaderName HEADER.html
</IfModule>
`

const certbotApacheVhost = `<IfModule mod_ssl.c>
<VirtualHost *:443>
    ServerName app.example.test
    DocumentRoot /var/www/app
    ErrorLog ${APACHE_LOG_DIR}/error.log
    CustomLog ${APACHE_LOG_DIR}/access.log combined
    RewriteEngine on
    RewriteCond %{SERVER_NAME} =app.example.test
Include /etc/letsencrypt/options-ssl-apache.conf
SSLCertificateFile /etc/letsencrypt/live/app.example.test/fullchain.pem
SSLCertificateKeyFile /etc/letsencrypt/live/app.example.test/privkey.pem
</VirtualHost>
</IfModule>
`

const certbotApacheOptions = `# This file contains important security parameters. If you modify this file
# manually, Certbot will be unable to automatically provide future security
# updates. Instead, Certbot will print and log an error message with a path to
# the up-to-date file that you will need to refer to when manually updating
# this file. Contents follow the Mozilla intermediate template.

SSLEngine on

# Intermediate configuration, tweak to your needs
SSLProtocol             all -SSLv2 -SSLv3 -TLSv1 -TLSv1.1
SSLCipherSuite          ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256
SSLHonorCipherOrder     off
SSLSessionTickets       off

SSLOptions +StrictRequire

# Add vhost name to log entries:
LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-agent}i\"" vhost_combined
LogFormat "%v %h %l %u %t \"%r\" %>s %b" vhost_common
`

func debApacheTree() map[string]string {
	return map[string]string{
		"/etc/apache2/apache2.conf":                    debApache2Conf,
		"/etc/apache2/ports.conf":                      debPorts,
		"/etc/apache2/mods-enabled/ssl.load":           "# Depends: setenvif mime socache_shmcb\nLoadModule ssl_module /usr/lib/apache2/modules/mod_ssl.so\n",
		"/etc/apache2/mods-enabled/ssl.conf":           debSSLMod,
		"/etc/apache2/mods-enabled/setenvif.conf":      debSetEnvIf,
		"/etc/apache2/mods-enabled/autoindex.conf":     debAutoindex,
		"/etc/apache2/conf-enabled/serve-cgi-bin.conf": debServeCGI,
		"/etc/apache2/conf-enabled/security.conf":      "ServerTokens OS\nServerSignature On\nTraceEnable Off\n",
		"/etc/apache2/sites-enabled/000-default.conf":  debDefault000,
		"/etc/apache2/sites-enabled/default-ssl.conf":  debDefaultSSL,
	}
}

func TestRound9ApacheRealisticTrees(t *testing.T) {
	t.Run("debian default-ssl stock", func(t *testing.T) {
		reviewRun(t, catalog.ToolApacheConfig, debApacheTree(), "/etc/apache2/apache2.conf", realisticProfilePair(
			realisticExpected(catalog.Fail, 1, 2, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:         catalog.Warn,
				catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed: catalog.Fail,
			}),
			realisticExpected(catalog.Fail, 1, 2, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:         catalog.Fail,
				catalog.ReasonTLSConfProtocolsTLS11OrLowerAllowed: catalog.Fail,
			}),
		))
	})
	t.Run("debian certbot vhost", func(t *testing.T) {
		tree := debApacheTree()
		delete(tree, "/etc/apache2/sites-enabled/default-ssl.conf")
		tree["/etc/apache2/sites-enabled/app-le-ssl.conf"] = certbotApacheVhost
		tree["/etc/letsencrypt/options-ssl-apache.conf"] = certbotApacheOptions
		reviewRun(t, catalog.ToolApacheConfig, tree, "/etc/apache2/apache2.conf", realisticProfilePair(
			realisticExpected(catalog.Warn, 1, 2, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Warn,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
			realisticExpected(catalog.Fail, 1, 2, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Fail,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
		))
	})
	t.Run("rhel httpd ssl.conf", func(t *testing.T) {
		reviewRun(t, catalog.ToolApacheConfig, map[string]string{
			"/etc/httpd/conf/httpd.conf": `ServerRoot "/etc/httpd"
Listen 80
Include conf.modules.d/*.conf
User apache
Group apache
ServerAdmin root@localhost
<Directory />
    AllowOverride none
    Require all denied
</Directory>
DocumentRoot "/var/www/html"
<IfModule dir_module>
    DirectoryIndex index.html
</IfModule>
<Files ".ht*">
    Require all denied
</Files>
ErrorLog "logs/error_log"
<IfModule log_config_module>
    LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-Agent}i\"" combined
    CustomLog "logs/access_log" combined
</IfModule>
<IfModule mime_module>
    TypesConfig /etc/mime.types
    AddType application/x-compress .Z
</IfModule>
AddDefaultCharset UTF-8
EnableSendfile on
IncludeOptional conf.d/*.conf
`,
			"/etc/httpd/conf.modules.d/00-ssl.conf": "LoadModule ssl_module modules/mod_ssl.so\n",
			"/etc/httpd/conf.d/ssl.conf": `Listen 443 https
SSLPassPhraseDialog exec:/usr/libexec/httpd-ssl-pass-dialog
SSLSessionCache         shmcb:/run/httpd/sslcache(512000)
SSLSessionCacheTimeout  300
SSLCryptoDevice builtin
<VirtualHost _default_:443>
ErrorLog logs/ssl_error_log
TransferLog logs/ssl_access_log
LogLevel warn
SSLEngine on
SSLHonorCipherOrder on
SSLCipherSuite PROFILE=SYSTEM
SSLProxyCipherSuite PROFILE=SYSTEM
SSLCertificateFile /etc/pki/tls/certs/localhost.crt
SSLCertificateKeyFile /etc/pki/tls/private/localhost.key
<FilesMatch "\.(cgi|shtml|phtml|php)$">
    SSLOptions +StdEnvVars
</FilesMatch>
<Directory "/var/www/cgi-bin">
    SSLOptions +StdEnvVars
</Directory>
BrowserMatch "MSIE [2-5]" \
         nokeepalive ssl-unclean-shutdown \
         downgrade-1.0 force-response-1.0
CustomLog logs/ssl_request_log \
          "%t %h %{SSL_PROTOCOL}x %{SSL_CIPHER}x \"%r\" %b"
</VirtualHost>
`,
		}, "/etc/httpd/conf/httpd.conf", realisticProfilePair(
			realisticExpected(catalog.Warn, 1, 1, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Warn,
				catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
			}),
			realisticExpected(catalog.Fail, 1, 1, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Fail,
				catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
			}),
		))
	})
}

const debHAProxy = `global
	log /dev/log	local0
	log /dev/log	local1 notice
	chroot /var/lib/haproxy
	stats socket /run/haproxy/admin.sock mode 660 level admin
	stats timeout 30s
	user haproxy
	group haproxy
	daemon

	# Default SSL material locations
	ca-base /etc/ssl/certs
	crt-base /etc/ssl/private

	# Mozilla intermediate configuration.
	ssl-default-bind-ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256
	ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
	ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets

defaults
	log	global
	mode	http
	option	httplog
	option	dontlognull
	timeout connect 5000
	timeout client  50000
	timeout server  50000
	errorfile 400 /etc/haproxy/errors/400.http
	errorfile 503 /etc/haproxy/errors/503.http

frontend fe_http
	bind *:80
	http-request redirect scheme https code 301 unless { ssl_fc }

frontend fe_https
	bind *:443 ssl crt /etc/haproxy/certs/ alpn h2,http/1.1
	bind :::443 v4v6 ssl crt /etc/haproxy/certs/site.pem
	http-request set-header X-Forwarded-Proto https
	http-response set-header Strict-Transport-Security "max-age=63072000"
	log-format "%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc %sq/%bq %hr %hs %{+Q}r"
	acl is_api path_beg /api
	use_backend be_api if is_api
	default_backend be_web

backend be_web
	balance roundrobin
	option httpchk GET /health
	server web1 127.0.0.1:8080 check

backend be_api
	server api1 127.0.0.1:9090 check ssl verify none
`

func TestRound9HAProxyRealisticTrees(t *testing.T) {
	t.Run("debian global defaults two binds", func(t *testing.T) {
		reviewRun(t, catalog.ToolHAProxyConfig, map[string]string{
			"/etc/haproxy/haproxy.cfg":     debHAProxy,
			"/etc/haproxy/certs/site.pem":  "x",
			"/etc/haproxy/errors/400.http": "x",
		}, "/etc/haproxy/haproxy.cfg", realisticProfilePair(
			realisticExpected(catalog.Warn, 2, 1, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Warn,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
			realisticExpected(catalog.Fail, 2, 1, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:  catalog.Fail,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
		))
	})
	t.Run("with hybrid curves global", func(t *testing.T) {
		cfg := strings.Replace(debHAProxy, "ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets", "ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets\n\tssl-default-bind-curves X25519MLKEM768:secp384r1", 1)
		reviewRun(t, catalog.ToolHAProxyConfig, map[string]string{
			"/etc/haproxy/haproxy.cfg":    cfg,
			"/etc/haproxy/certs/site.pem": "x",
		}, "/etc/haproxy/haproxy.cfg", realisticProfilePair(
			realisticExpected(catalog.Pass, 2, 1, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsHybridP384Only: catalog.Pass,
				catalog.ReasonTLSConfProtocolsTLS13Only:   catalog.Pass,
			}),
			realisticExpected(catalog.Warn, 2, 1, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsHybridP384Only: catalog.Warn,
				catalog.ReasonTLSConfProtocolsTLS13Only:   catalog.Pass,
			}),
		))
	})
}

func TestRound9NonGradingContinuationsAreIgnored(t *testing.T) {
	cases := []struct {
		name   string
		tool   catalog.ToolID
		path   string
		config string
	}{
		{
			name: "apache logging and browser rules",
			tool: catalog.ToolApacheConfig,
			path: "/etc/apache2/apache2.conf",
			config: "LogFormat \"%h %l %u\" combined \\\n \"%{Referer}i\"\n" +
				"BrowserMatch \"MSIE 4.0\" nokeepalive \\\n downgrade-1.0 force-response-1.0\n" +
				"<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.3\n" +
				"SSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n",
		},
		{
			name: "haproxy log format",
			tool: catalog.ToolHAProxyConfig,
			path: "/etc/haproxy/haproxy.cfg",
			config: "global\n ssl-default-bind-options ssl-min-ver TLSv1.3\n" +
				" ssl-default-bind-curves X25519MLKEM768:secp384r1\n" +
				"frontend edge\n log-format \"%ci:%cp %ft\" \\\n \"%b/%s %ST\"\n bind :443 ssl\n",
		},
		{
			name: "openssl signature list",
			tool: catalog.ToolOpenSSLCNF,
			path: "/etc/ssl/openssl.cnf",
			config: opensslSystemDefault("MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n" +
				"SignatureAlgorithms = ECDSA+SHA256:\\\nRSA+SHA256\n"),
		},
		{
			name: "nginx response header",
			tool: catalog.ToolNginxConfig,
			path: "/etc/nginx/nginx.conf",
			config: "http { server { listen 443 ssl; ssl_protocols TLSv1.3; " +
				"ssl_ecdh_curve X25519MLKEM768:secp384r1; add_header X-Test \"one\" \\\n \"two\"; } }\n",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := runTLSConfFixtureDirect(t, tc.tool, map[string]string{tc.path: tc.config}, tc.path, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict == catalog.Error || !tlsConfHas(result, catalog.ReasonTLSConfProtocolsTLS13Only) {
				t.Fatalf("non-grading continuation withheld TLS grades: %+v", result.Target)
			}
		})
	}
}

func TestRound9RelevantContinuationsFailClosed(t *testing.T) {
	cases := []struct {
		name   string
		tool   catalog.ToolID
		path   string
		config string
	}{
		{
			name: "nginx grade keyword",
			tool: catalog.ToolNginxConfig,
			path: "/etc/nginx/nginx.conf",
			config: "http { server { listen 443 ssl; ssl_proto\\\ncols TLSv1.3; " +
				"ssl_ecdh_curve X25519MLKEM768:secp384r1; } }\n",
		},
		{
			name: "apache activation keyword",
			tool: catalog.ToolApacheConfig,
			path: "/etc/apache2/apache2.conf",
			config: "<VirtualHost *:443>\nSSLEn\\\ngine on\nSSLProtocol -all +TLSv1.3\n" +
				"SSLOpenSSLConfCmd Groups X25519MLKEM768:secp384r1\n</VirtualHost>\n",
		},
		{
			name: "haproxy activation keyword",
			tool: catalog.ToolHAProxyConfig,
			path: "/etc/haproxy/haproxy.cfg",
			config: "global\n ssl-default-bind-options ssl-min-ver TLSv1.3\n" +
				" ssl-default-bind-curves X25519MLKEM768:secp384r1\nfrontend edge\n bi\\\nnd :443 ssl\n",
		},
		{
			name: "openssl activation key",
			tool: catalog.ToolOpenSSLCNF,
			path: "/etc/ssl/openssl.cnf",
			config: strings.Replace(opensslSystemDefault("MinProtocol = TLSv1.3\nGroups = X25519MLKEM768:secp384r1\n"),
				string(tlsconf.DirectiveOpenSSLConf)+" = init", "openssl_con\\\nf = init", 1),
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			result := runTLSConfFixtureDirect(t, tc.tool, map[string]string{tc.path: tc.config}, tc.path, catalog.Pragmatic)
			if result.Target == nil || result.Target.Verdict != catalog.Error {
				t.Fatalf("relevant continued statement allowed pass: %+v", result.Target)
			}
		})
	}
}

func TestRound9QuotedPathTokensRemainPlain(t *testing.T) {
	cases := []struct {
		software tlsconf.Software
		line     string
	}{
		{tlsconf.SoftwareApache, `ServerRoot "/etc/httpd"`},
		{tlsconf.SoftwareApache, `Include "/etc/apache2/sites-enabled/*.conf"`},
		{tlsconf.SoftwareApache, `IncludeOptional "conf-enabled/*.conf"`},
		{tlsconf.SoftwareApache, `SSLCertificateFile "/etc/pki/tls/certs/localhost.crt"`},
		{tlsconf.SoftwareApache, `SSLOpenSSLConfCmd DHParameters "/etc/httpd/dh.pem"`},
		{tlsconf.SoftwareNginx, `include "/etc/nginx/conf.d/*.conf";`},
		{tlsconf.SoftwareNginx, `ssl_certificate "/etc/pki/nginx/server.crt";`},
		{tlsconf.SoftwareNginx, `ssl_dhparam "/etc/nginx/dh.pem";`},
		{tlsconf.SoftwareOpenSSL, `.include="/etc/ssl/weak.cnf"`},
		{tlsconf.SoftwareOpenSSL, `.include = "/etc/ssl/weak.cnf"`},
	}
	for _, tc := range cases {
		if !tlsconf.PlainStatement(tc.line, tc.software) {
			t.Errorf("quoted path-only statement rejected for %s", tc.software)
		}
	}
}

func TestRound9OutsideRootGlobHasFixedDetail(t *testing.T) {
	path := "/etc/nginx/nginx.conf"
	config := "http { include /opt/nginx/modules/*.conf; server { listen 443 ssl; ssl_protocols TLSv1.3; ssl_ecdh_curve X25519MLKEM768:secp384r1; } }\n"
	result := tlsConfRun(catalog.ToolNginxConfig, newFixture(t, map[string]string{path: config}), path)
	if result.Target == nil || result.Target.Verdict != catalog.Error || len(result.Target.Errors) == 0 {
		t.Fatalf("outside-root glob passed: %+v", result.Target)
	}
	message := result.Target.Errors[0].Message
	if !strings.Contains(message, "configuration glob path outside approved roots") || strings.Contains(message, "glob cap") {
		t.Fatalf("outside-root glob detail=%q", message)
	}
}

func TestRound9RHELCertificatePathWithinX509Roots(t *testing.T) {
	paths, outside := referencedCertificatePaths([]string{"/etc/pki/tls/certs/localhost.crt"}, x509FileRoots())
	if len(paths) != 1 || outside != 0 {
		t.Fatalf("RHEL certificate references=%v outside=%d; want in-root reference", paths, outside)
	}
}

const rhelOpenSSLCnf = `# This definition stops the following lines choking if HOME isn't
# defined.
HOME			= .

# Use this in order to automatically load providers.
openssl_conf = openssl_init

# Comment out the next line to ignore configuration errors
config_diagnostics = 1

oid_section = new_oids

[ new_oids ]
tsa_policy1 = 1.2.3.4.1
tsa_policy2 = 1.2.3.4.5.6

[openssl_init]
providers = provider_sect
# Load default TLS policy configuration
ssl_conf = ssl_module
alg_section = evp_properties

[ evp_properties ]
#This section is intentionally added empty here
#to be tuned on particular systems

[provider_sect]
default = default_sect

[default_sect]
activate = 1

[ ssl_module ]
system_default = crypto_policy

[ crypto_policy ]
.include = /etc/crypto-policies/back-ends/opensslcnf.config

[ ca ]
default_ca	= CA_default

[ CA_default ]
dir		= /etc/pki/CA
certs		= $dir/certs
crl_dir		= $dir/crl
database	= $dir/index.txt
new_certs_dir	= $dir/newcerts
certificate	= $dir/cacert.pem
serial		= $dir/serial
private_key	= $dir/private/cakey.pem
x509_extensions	= usr_cert
default_days	= 365
default_md	= sha256
policy		= policy_match

[ policy_match ]
countryName		= match
stateOrProvinceName	= match
organizationName	= match
organizationalUnitName	= optional
commonName		= supplied
emailAddress		= optional

[ req ]
default_bits		= 2048
default_md		= sha256
distinguished_name	= req_distinguished_name
attributes		= req_attributes
x509_extensions	= v3_ca
string_mask = utf8only

[ req_distinguished_name ]
countryName			= Country Name (2 letter code)
countryName_default		= XX
countryName_min			= 2
countryName_max			= 2
commonName			= Common Name (eg, your name or your server\'s hostname)
commonName_max			= 64

[ req_attributes ]
challengePassword		= A challenge password
challengePassword_min		= 4
challengePassword_max		= 20

[ usr_cert ]
basicConstraints=CA:FALSE
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid,issuer

[ v3_ca ]
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid:always,issuer
basicConstraints = critical,CA:true
`

const rhel9Backend = `CipherString = @SECLEVEL=2:kEECDH:kRSA:kEDH:kPSK:kDHEPSK:kECDHEPSK:kRSAPSK:-aDSS:-3DES:!DES:!RC4:!RC2:!IDEA:-SEED:!eNULL:!aNULL:!MD5:-SHA384:-CAMELLIA:-ARIA:-AESCCM8
Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256
TLS.MinProtocol = TLSv1.2
TLS.MaxProtocol = TLSv1.3
DTLS.MinProtocol = DTLSv1.2
DTLS.MaxProtocol = DTLSv1.2
SignatureAlgorithms = ECDSA+SHA256:ECDSA+SHA384:ECDSA+SHA512:ed25519:ed448:rsa_pss_pss_sha256:rsa_pss_pss_sha384:rsa_pss_pss_sha512:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:RSA+SHA256:RSA+SHA384:RSA+SHA512:ECDSA+SHA224:RSA+SHA224
Groups = X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
`

const rhel10Backend = `CipherString = @SECLEVEL=2:kEECDH:kRSA:kEDH:kPSK:kDHEPSK:kECDHEPSK:kRSAPSK:-aDSS:-3DES:!DES:!RC4:!RC2:!IDEA:-SEED:!eNULL:!aNULL:!MD5:-SHA384:-CAMELLIA:-ARIA:-AESCCM8
Ciphersuites = TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_AES_128_CCM_SHA256
TLS.MinProtocol = TLSv1.2
TLS.MaxProtocol = TLSv1.3
DTLS.MinProtocol = DTLSv1.2
DTLS.MaxProtocol = DTLSv1.2
SignatureAlgorithms = ?mldsa44:?mldsa65:?mldsa87:ECDSA+SHA256:ECDSA+SHA384
Groups = *X25519MLKEM768:*X25519:secp256r1:X448:secp521r1:secp384r1:ffdhe2048:ffdhe3072:ffdhe4096:ffdhe6144:ffdhe8192
`

const debianOpenSSL = `HOME			= .
openssl_conf = openssl_init
[openssl_init]
providers = provider_sect
ssl_conf = ssl_sect
[provider_sect]
default = default_sect
[default_sect]
# activate = 1
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
CipherString = DEFAULT:@SECLEVEL=2
[ ca ]
default_ca	= CA_default
[ CA_default ]
dir		= ./demoCA
certs		= $dir/certs
`

func TestRound9OpenSSLRealisticTrees(t *testing.T) {
	t.Run("rhel9 openssl.cnf -> backend", func(t *testing.T) {
		reviewRun(t, catalog.ToolOpenSSLCNF, map[string]string{
			"/etc/pki/tls/openssl.cnf":                         rhelOpenSSLCnf,
			"/etc/crypto-policies/back-ends/opensslcnf.config": rhel9Backend,
		}, "/etc/pki/tls/openssl.cnf", realisticProfilePair(
			realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsNoHybridListed:  catalog.Fail,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
			realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsNoHybridListed:  catalog.Fail,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
		))
	})
	t.Run("rhel9 backend direct", func(t *testing.T) {
		reviewRun(t, catalog.ToolOpenSSLCNF, map[string]string{
			"/etc/crypto-policies/back-ends/opensslcnf.config": rhel9Backend,
		}, "/etc/crypto-policies/back-ends/opensslcnf.config", realisticProfilePair(
			realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsNoHybridListed:  catalog.Fail,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
			realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsNoHybridListed:  catalog.Fail,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
		))
	})
	t.Run("rhel10 openssl.cnf -> backend PQ", func(t *testing.T) {
		reviewRun(t, catalog.ToolOpenSSLCNF, map[string]string{
			"/etc/pki/tls/openssl.cnf":                         rhelOpenSSLCnf,
			"/etc/crypto-policies/back-ends/opensslcnf.config": rhel10Backend,
		}, "/etc/pki/tls/openssl.cnf", realisticProfilePair(
			realisticExpected(catalog.Warn, 1, 0, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsHybridWithWeak:  catalog.Warn,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
			realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsHybridWithWeak:  catalog.Fail,
				catalog.ReasonTLSConfProtocolsTLS12Allowed: catalog.Warn,
			}),
		))
	})
	t.Run("debian openssl.cnf", func(t *testing.T) {
		reviewRun(t, catalog.ToolOpenSSLCNF, map[string]string{
			"/etc/ssl/openssl.cnf": debianOpenSSL,
		}, "/etc/ssl/openssl.cnf", realisticProfilePair(
			realisticExpected(catalog.Warn, 1, 0, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Warn,
				catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
			}),
			realisticExpected(catalog.Fail, 1, 0, map[catalog.Reason]catalog.Outcome{
				catalog.ReasonTLSConfGroupsDefaultAssumed:    catalog.Fail,
				catalog.ReasonTLSConfProtocolsDefaultAssumed: catalog.Info,
			}),
		))
	})
}
