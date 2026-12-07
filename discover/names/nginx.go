// SPDX-License-Identifier: Apache-2.0

package names

import (
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// nginx locations and approved roots.
var (
	NginxFiles = []string{"/etc/nginx/nginx.conf", "/etc/nginx/sites-enabled/*", "/etc/nginx/conf.d/*.conf"}
	NginxRoots = []string{"/etc/nginx"}
)

const nginxServerName = "server_name"

// Nginx extracts server_name tokens, skipping the catch-all "_", regular
// expressions, wildcards and variables.
func Nginx(op Opener) Result {
	var res Result
	for _, pattern := range NginxFiles {
		for _, f := range op.Glob(pattern, NginxRoots) {
			data := op.ReadFile(f, NginxRoots)
			if data == nil {
				continue
			}
			res.Read = true
			res.nginxFile(data)
		}
	}
	return res
}

func (r *Result) nginxFile(data []byte) {
	var words []string
	for _, line := range lines(data) {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		words = append(words, strings.Fields(strings.ReplaceAll(line, ";", " ; "))...)
	}
	for i := 0; i < len(words); i++ {
		if words[i] != nginxServerName {
			continue
		}
		for j := i + 1; j < len(words) && words[j] != ";"; j++ {
			w := words[j]
			switch {
			case w == "_", strings.HasPrefix(w, "~"), strings.HasPrefix(w, "$"):
			case strings.HasPrefix(w, string(wildcardNamePattern)) || strings.HasPrefix(w, ".") || strings.HasSuffix(w, ".*"):
				r.Wildcards = append(r.Wildcards, w)
			default:
				r.add(w, HTTPSPort, report.NameSourceNginx)
			}
			i = j
		}
	}
}
