// SPDX-License-Identifier: Apache-2.0

package caddyfile

import (
	"encoding/json"
	"sort"
	"strings"
)

// jsonConfig is the subset of a Caddy JSON configuration the audit reads.
type jsonConfig struct {
	Apps struct {
		TLS *struct {
			Automation *struct {
				Policies []struct {
					Subjects []string `json:"subjects"`
					KeyType  string   `json:"key_type"`
				} `json:"policies"`
			} `json:"automation"`
		} `json:"tls"`
		HTTP *struct {
			Servers map[string]struct {
				Listen   []string `json:"listen"`
				Policies []struct {
					Match *struct {
						SNI []string `json:"sni"`
					} `json:"match"`
					Curves      []string `json:"curves"`
					ProtocolMin string   `json:"protocol_min"`
				} `json:"tls_connection_policies"`
			} `json:"servers"`
		} `json:"http"`
	} `json:"apps"`
}

const defaultPolicyLabel = "default policy"

// ParseJSON reads a Caddy JSON configuration (for example
// /etc/caddy/caddy.json or the autosave.json the admin API writes).
func ParseJSON(data []byte, file string) Config {
	cfg := Config{JSON: true, Files: []string{file}}
	var doc jsonConfig
	if err := json.Unmarshal(data, &doc); err != nil {
		cfg.Problems = append(cfg.Problems, Problem{File: file, Kind: ProblemInvalidJSON})
		return cfg
	}
	if doc.Apps.HTTP != nil {
		names := make([]string, 0, len(doc.Apps.HTTP.Servers))
		for name := range doc.Apps.HTTP.Servers {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			srv := doc.Apps.HTTP.Servers[name]
			if len(srv.Policies) == 0 {
				if !listensOnHTTPS(srv.Listen) {
					continue
				}
				cfg.addSite(Site{Label: "server " + name + " " + defaultPolicyLabel})
				continue
			}
			for _, pol := range srv.Policies {
				label := "server " + name + " " + defaultPolicyLabel
				if pol.Match != nil && len(pol.Match.SNI) > 0 {
					label = strings.Join(pol.Match.SNI, ", ")
				}
				s := Site{Label: label, CurvesSet: pol.Curves != nil}
				for _, raw := range pol.Curves {
					if c, err := ParseCurve(raw); err == nil {
						s.Curves = append(s.Curves, c)
					} else {
						s.Unknown = append(s.Unknown, raw)
						s.CurvesUnknown = true
					}
				}
				if pol.ProtocolMin != "" {
					if proto, err := ParseProtocol(pol.ProtocolMin); err == nil {
						s.MinProtocol = proto
					} else {
						s.Unknown = append(s.Unknown, pol.ProtocolMin)
						s.ProtocolsUnknown = true
					}
				}
				cfg.addSite(s)
			}
		}
	}
	if doc.Apps.TLS != nil && doc.Apps.TLS.Automation != nil {
		for _, pol := range doc.Apps.TLS.Automation.Policies {
			label := "automation " + defaultPolicyLabel
			if len(pol.Subjects) > 0 {
				label = strings.Join(pol.Subjects, ", ")
			}
			s := Site{Label: label}
			if pol.KeyType != "" {
				if kt, err := ParseKeyType(pol.KeyType); err == nil {
					s.KeyType, s.KeyTypeSet = kt, true
				} else {
					s.Unknown = append(s.Unknown, pol.KeyType)
					s.KeyTypeUnknown = true
				}
			}
			if len(cfg.KeyTypePolicies) >= maxSites {
				if len(cfg.Problems) < maxProblems {
					cfg.Problems = append(cfg.Problems, Problem{File: file, Kind: ProblemTooManySites})
				}
				break
			}
			cfg.KeyTypePolicies = append(cfg.KeyTypePolicies, s)
		}
	}
	if len(cfg.Sites) > 0 && len(cfg.KeyTypePolicies) == 0 {
		cfg.KeyTypePolicies = []Site{{Label: "automation " + defaultPolicyLabel}}
	}
	return cfg
}

func (cfg *Config) addSite(s Site) {
	if len(cfg.Sites) >= maxSites {
		if len(cfg.Problems) < maxProblems {
			cfg.Problems = append(cfg.Problems, Problem{Kind: ProblemTooManySites})
		}
		return
	}
	cfg.Sites = append(cfg.Sites, s)
}

func listensOnHTTPS(listen []string) bool {
	for _, l := range listen {
		if strings.HasSuffix(l, ":443") {
			return true
		}
	}
	return false
}
