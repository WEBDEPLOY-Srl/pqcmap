// SPDX-License-Identifier: Apache-2.0
package names

import (
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// Host name files, read as the last resort for port 443.
var (
	HostnamePath  = "/etc/hostname"
	HostsPath     = "/etc/hosts"
	HostnameRoots = []string{"/etc"}
)

// Hostname returns the FQDN from /etc/hosts for the name in /etc/hostname,
// or the name itself when no FQDN is listed.
func Hostname(op Opener) Result {
	var res Result
	data := op.ReadFile(HostnamePath, HostnameRoots)
	if data == nil {
		return res
	}
	res.Read = true
	all := lines(data)
	if len(all) == 0 {
		return res
	}
	short := strings.ToLower(strings.TrimSpace(all[0]))
	if short == "" {
		return res
	}
	fqdn := ""
	if hosts := op.ReadFile(HostsPath, HostnameRoots); hosts != nil {
		for _, line := range lines(hosts) {
			if i := strings.IndexByte(line, '#'); i >= 0 {
				line = line[:i]
			}
			fields := strings.Fields(strings.ToLower(line))
			if len(fields) < 2 {
				continue
			}
			match := false
			candidate := ""
			for _, f := range fields[1:] {
				if f == short || strings.HasPrefix(f, short+".") {
					match = true
				}
				if candidate == "" && strings.HasPrefix(f, short+".") {
					candidate = f
				}
			}
			if match && candidate != "" {
				fqdn = candidate
				break
			}
		}
	}
	if fqdn == "" {
		fqdn = short
	}
	res.add(fqdn, HTTPSPort, report.NameSourceHostname)
	return res
}
