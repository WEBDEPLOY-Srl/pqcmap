// SPDX-License-Identifier: Apache-2.0
package names

import (
	"net"
	"path"
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// Caddyfile locations and approved roots.
var (
	CaddyfilePath  = "/etc/caddy/Caddyfile"
	CaddyfileRoots = []string{"/etc/caddy"}
)

const (
	maxImportDepth = 8
	maxImportFiles = 64
	// maxImportsPerFile bounds the import directives followed in one file.
	maxImportsPerFile = 32
	caddyImport       = "import"
	schemeHTTP        = "http://"
	schemeHTTPS       = "https://"
	httpPort          = 80
)

type caddyParser struct {
	op    Opener
	roots []string
	seen  map[string]bool
	res   Result
}

// Caddyfile extracts site addresses from the Caddyfile and the files its
// top-level import directives name.
func Caddyfile(op Opener) Result {
	p := &caddyParser{op: op, roots: CaddyfileRoots, seen: map[string]bool{}}
	p.file(CaddyfilePath, 0)
	return p.res
}

// tokens splits a line into whitespace-separated tokens, dropping a comment
// that starts with a token beginning with '#', and separating braces.
func tokens(line string) []string {
	var out []string
	for _, f := range strings.Fields(line) {
		if strings.HasPrefix(f, "#") {
			break
		}
		switch {
		case f != "{" && strings.HasSuffix(f, "{"):
			out = append(out, strings.TrimSuffix(f, "{"), "{")
		default:
			out = append(out, f)
		}
	}
	return out
}

func (p *caddyParser) file(name string, depth int) {
	if depth > maxImportDepth || len(p.seen) >= maxImportFiles || p.seen[name] {
		return
	}
	p.seen[name] = true
	data := p.op.ReadFile(name, p.roots)
	if data == nil {
		return
	}
	p.res.Read = true
	all := lines(data)
	snippets := map[string]bool{}
	for _, line := range all {
		t := tokens(line)
		if len(t) > 0 && strings.HasPrefix(t[0], "(") && strings.HasSuffix(t[0], ")") {
			snippets[strings.Trim(t[0], "()")] = true
		}
	}
	level := 0
	blocks := 0
	imports := 0
	var pending []string
	sawHeader := false
	var firstBare []string
	for _, line := range all {
		t := tokens(line)
		if len(t) == 0 {
			continue
		}
		if level == 0 {
			switch {
			case t[0] == caddyImport && len(t) > 1:
				imports++
				if imports > maxImportsPerFile {
					p.res.OmittedImports++
					continue
				}
				p.importDirective(name, t[1], snippets, depth)
				continue
			case len(t) == 1 && t[0] == "{":
				if pending != nil {
					p.header(pending)
					sawHeader = true
					pending = nil
				}
				level++
				blocks++
				continue
			case t[len(t)-1] == "{":
				head := t[:len(t)-1]
				if !(len(head) == 1 && (strings.HasPrefix(head[0], "(") || strings.HasPrefix(head[0], "&("))) {
					p.header(head)
					sawHeader = true
				}
				level++
				blocks++
				continue
			default:
				pending = t
				if firstBare == nil && blocks == 0 {
					firstBare = t
				}
			}
		}
		for _, tok := range t {
			switch tok {
			case "{":
				level++
			case "}":
				if level > 0 {
					level--
				}
			}
		}
	}
	// A Caddyfile with a single site may omit the braces: its first line
	// is then the site address.
	if !sawHeader && firstBare != nil {
		p.header(firstBare)
	}
}

func (p *caddyParser) importDirective(from, pattern string, snippets map[string]bool, depth int) {
	if snippets[pattern] {
		return
	}
	// Checked before the glob runs, so a file of import lines costs nothing
	// once the file cap is reached.
	if len(p.seen) >= maxImportFiles || depth >= maxImportDepth {
		p.res.OmittedImports++
		return
	}
	if !strings.HasPrefix(pattern, "/") {
		pattern = path.Join(path.Dir(from), pattern)
	}
	for _, match := range p.op.Glob(pattern, p.roots) {
		p.file(match, depth+1)
	}
}

func (p *caddyParser) header(addrs []string) {
	for _, tok := range addrs {
		for _, addr := range strings.Split(tok, ",") {
			p.address(strings.TrimSpace(addr))
		}
	}
}

// address handles one site address: scheme and path are stripped, http://
// and port-only addresses and placeholders are skipped, wildcards are
// recorded separately.
func (p *caddyParser) address(addr string) {
	if addr == "" || strings.ContainsAny(addr, "{}") {
		return
	}
	if strings.HasPrefix(addr, schemeHTTP) {
		return
	}
	addr = strings.TrimPrefix(addr, schemeHTTPS)
	if i := strings.IndexByte(addr, '/'); i >= 0 {
		addr = addr[:i]
	}
	if strings.HasPrefix(addr, ":") {
		return
	}
	host, port := addr, HTTPSPort
	if h, ps, err := net.SplitHostPort(addr); err == nil {
		n, err := strconv.Atoi(ps)
		if err != nil || n < 1 || n > 65535 {
			return
		}
		host, port = h, n
	}
	if port == httpPort {
		return
	}
	if strings.Contains(host, string(wildcardNamePattern)) {
		p.res.Wildcards = append(p.res.Wildcards, host)
		return
	}
	p.res.add(host, port, report.NameSourceCaddyfile)
}
