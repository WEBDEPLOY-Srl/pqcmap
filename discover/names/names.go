// SPDX-License-Identifier: Apache-2.0

// Package names extracts TLS server names from configuration files and
// certificates. It never opens files itself: the caller supplies an Opener
// backed by the handle-bound walk of package discover.
package names

import (
	"bytes"
	"net/netip"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// HTTPSPort is where a name without an explicit port attaches.
const HTTPSPort = 443

// MaxLineBytes bounds one configuration line; longer lines are skipped.
const MaxLineBytes = 64 << 10

const maxNameBytes = 253

type namePatternWildcard string

const wildcardNamePattern namePatternWildcard = "*"

// Opener reads files and expands globs under approved roots. ReadFile
// returns nil data for anything that could not be read; the opener records
// the reason in the report itself.
type Opener interface {
	ReadFile(path string, roots []string) []byte
	Glob(pattern string, roots []string) []string
}

// Name is one candidate server name with the port it fronts.
type Name struct {
	Name   string
	Port   int
	Source report.NameSource
}

// Result is the output of one name source.
type Result struct {
	Names []Name
	// Wildcards are wildcard site addresses, reported as tls_name_unknown.
	Wildcards []string
	// Read is true when at least one input file of the source was read.
	Read bool
	// OmittedImports counts Caddyfile import directives that were not
	// followed (per-file and total-file caps).
	OmittedImports int
}

func (r *Result) add(name string, port int, source report.NameSource) {
	if clean, ok := Clean(name); ok {
		r.Names = append(r.Names, Name{Name: clean, Port: port, Source: source})
	}
}

// Clean validates a DNS name for SNI use: lowercase letters, digits, hyphens
// and dots, labels of 1 to 63 bytes, at most 253 bytes. Wildcards, IP
// literals and localhost are rejected.
func Clean(raw string) (string, bool) {
	name := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if name == "" || len(name) > maxNameBytes || name == "localhost" || strings.HasSuffix(name, ".localhost") {
		return "", false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return "", false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", false
			}
		}
	}
	return name, true
}

// lines splits data into lines, skipping lines longer than MaxLineBytes.
func lines(data []byte) []string {
	var out []string
	for len(data) > 0 {
		var line []byte
		if i := bytes.IndexByte(data, '\n'); i >= 0 {
			line, data = data[:i], data[i+1:]
		} else {
			line, data = data, nil
		}
		if len(line) > MaxLineBytes {
			continue
		}
		out = append(out, strings.TrimRight(string(line), "\r"))
	}
	return out
}
