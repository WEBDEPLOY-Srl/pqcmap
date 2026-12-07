// SPDX-License-Identifier: Apache-2.0

package names

import (
	"encoding/json"
	"net"
	"strconv"

	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// Caddy JSON locations. The autosave file is root-only (0600 caddy) and is
// read only when the effective uid is 0.
var (
	CaddyJSONGlob     = "/etc/caddy/*.json"
	CaddyJSONRoots    = []string{"/etc/caddy"}
	CaddyAutosavePath = "/var/lib/caddy/.config/caddy/autosave.json"
	CaddyAutosaveRoot = []string{"/var/lib/caddy"}
)

type caddyJSON struct {
	Apps struct {
		TLS struct {
			Automation struct {
				Policies []struct {
					Subjects []string `json:"subjects"`
				} `json:"policies"`
			} `json:"automation"`
		} `json:"tls"`
		HTTP struct {
			Servers map[string]struct {
				Listen []string `json:"listen"`
				Routes []struct {
					Match []struct {
						Host []string `json:"host"`
					} `json:"match"`
				} `json:"routes"`
			} `json:"servers"`
		} `json:"http"`
	} `json:"apps"`
}

// CaddyJSON extracts names from Caddy JSON configurations: TLS automation
// subjects attach to 443, route hosts to the ports their server listens on.
func CaddyJSON(op Opener, includeAutosave bool) Result {
	var res Result
	files := op.Glob(CaddyJSONGlob, CaddyJSONRoots)
	read := func(p string, roots []string) {
		data := op.ReadFile(p, roots)
		if data == nil {
			return
		}
		res.Read = true
		var cfg caddyJSON
		if json.Unmarshal(data, &cfg) != nil {
			return
		}
		for _, policy := range cfg.Apps.TLS.Automation.Policies {
			for _, s := range policy.Subjects {
				if !res.addHost(s, []int{HTTPSPort}) {
					return
				}
			}
		}
		for _, server := range cfg.Apps.HTTP.Servers {
			ports := listenPorts(server.Listen)
			for _, route := range server.Routes {
				for _, m := range route.Match {
					for _, h := range m.Host {
						if !res.addHost(h, ports) {
							return
						}
					}
				}
			}
		}
	}
	for _, f := range files {
		read(f, CaddyJSONRoots)
		if res.OmittedNames > 0 {
			break
		}
	}
	if includeAutosave && res.OmittedNames == 0 {
		read(CaddyAutosavePath, CaddyAutosaveRoot)
	}
	return res
}

func (r *Result) addHost(host string, ports []int) bool {
	if len(host) > 0 && host[0] == '*' {
		return r.addWildcard(host)
	}
	clean, ok := Clean(host)
	if !ok {
		return true
	}
	for _, port := range ports {
		if !r.reserveName() {
			return false
		}
		r.Names = append(r.Names, Name{Name: clean, Port: port, Source: report.NameSourceCaddyJSON})
	}
	return true
}

// listenPorts returns the non-HTTP ports of Caddy listener addresses such as
// ":443" or "tcp/0.0.0.0:8443"; no listener means 443.
func listenPorts(listen []string) []int {
	var out []int
	for _, l := range listen {
		if i := lastSlash(l); i >= 0 {
			l = l[i+1:]
		}
		_, ps, err := net.SplitHostPort(l)
		if err != nil {
			continue
		}
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 || n == httpPort {
			continue
		}
		out = append(out, n)
	}
	if len(listen) == 0 {
		return []int{HTTPSPort}
	}
	return out
}

func lastSlash(s string) int {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '/' {
			return i
		}
	}
	return -1
}
