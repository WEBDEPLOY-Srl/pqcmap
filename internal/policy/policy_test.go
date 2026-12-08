// SPDX-License-Identifier: Apache-2.0
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

var privateIPv4 = regexp.MustCompile(`(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})`)
var privateIPv6 = regexp.MustCompile(`(?i)\bfd[0-9a-f]{2}(?::[0-9a-f]{0,4}){1,7}\b`)
var domainToken = regexp.MustCompile(`\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:it|org|com|net|io|eu|dev|app|cloud|gov)\b`)

type violation struct {
	path    string
	rule    string
	visited bool
}

type GoPackageName string

const CatalogPackageName GoPackageName = "catalog"

const oldProjectName = "pq" + "grade"

func TestSourcePolicy(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	compiledChecks := strings.Contains(string(mustRead(t, filepath.Join(root, "go.mod"))), "require ")
	if compiledChecks {
		t.Fatal("core module must not declare third-party dependencies")
	}
	visited := make(map[string]bool)
	visitedCount := 0
	for _, result := range scanTree(root) {
		if result.visited {
			visitedCount++
			visited[result.path] = true
			continue
		}
		t.Errorf("source policy %s: %s", result.rule, result.path)
	}
	closedValues, enumConstPositions := closedSetDefinitions(root)
	for _, result := range scanClosedSetLiterals(root, closedValues, enumConstPositions) {
		t.Errorf("source policy %s: %s", result.rule, result.path)
	}
	if visitedCount < 200 {
		t.Fatalf("source policy visited %d files; want at least 200", visitedCount)
	}
	t.Logf("source policy visited %d files", visitedCount)
	for _, name := range []string{"go.mod", "README.md", "probe/tlsprobe/tlsprobe.go", ".github/ISSUE_TEMPLATE/bug_report.yml"} {
		if !visited[name] {
			t.Fatalf("source policy did not visit %s", name)
		}
	}
}

func TestOldProjectNameGuard(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"README.md":         strings.ToUpper(oldProjectName),
		"CHANGELOG.md":      oldProjectName,
		"docs/CHANGELOG.md": oldProjectName,
		".git":              oldProjectName,
		"vendor/lib.go":     oldProjectName,
	}
	for name, contents := range files {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	found := map[string]bool{}
	for _, result := range scanTree(root) {
		if result.rule == "old-project-name" {
			found[result.path] = true
		}
	}
	if len(found) != 2 || !found["README.md"] || !found["docs/CHANGELOG.md"] {
		t.Fatalf("old-name matches = %v; want README.md and docs/CHANGELOG.md", found)
	}
}

func scanTree(root string) []violation {
	allowedTLS := filepath.ToSlash(filepath.Join("probe", "tlsprobe", "tlsprobe.go"))
	var results []violation
	add := func(path, rule string) {
		results = append(results, violation{path: path, rule: rule})
	}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			add(path, "walk-error")
			return nil
		}
		if entry.Name() == ".git" && !entry.IsDir() {
			return nil
		}
		if entry.IsDir() {
			if path != root && (entry.Name() == "vendor" || strings.HasPrefix(entry.Name(), ".") && entry.Name() != ".woodpecker" && entry.Name() != ".github") {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			add(path, "relative-path-error")
			return nil
		}
		rel = filepath.ToSlash(rel)
		results = append(results, violation{path: rel, visited: true})
		data, err := os.ReadFile(path)
		if err != nil {
			add(rel, "read-error")
			return nil
		}
		content := string(data)
		if rel != "CHANGELOG.md" && strings.Contains(strings.ToLower(content), oldProjectName) {
			add(rel, "old-project-name")
		}
		if privateIPv4.Match(data) || privateIPv6.Match(data) {
			add(rel, "private-address")
		}
		if !isPinnedCycloneDXSchema(rel) {
			for _, match := range domainToken.FindAllString(content, -1) {
				if !publicDomainAllowed(match) {
					add(rel, "unapproved-domain")
				}
			}
		}
		if strings.HasSuffix(rel, ".go") {
			for _, rule := range checkDotImportPolicy(rel, data) {
				add(rel, rule)
			}
			if !strings.HasSuffix(rel, "_test.go") && isPlainStringPolicyPackage(rel) {
				for _, rule := range checkPlainStringFieldPolicy(rel, data) {
					add(rel, rule)
				}
			}
			if !strings.HasSuffix(rel, "_test.go") {
				for _, rule := range checkGlobPolicy(rel, data) {
					add(rel, rule)
				}
				for _, rule := range checkExecPolicy(rel, data) {
					add(rel, rule)
				}
				for _, rule := range checkOpenPolicy(rel, data) {
					add(rel, rule)
				}
				for _, rule := range checkProbeSocketPolicy(rel, data) {
					add(rel, rule)
				}
				for _, rule := range checkSyscallPolicy(rel, data) {
					add(rel, rule)
				}
			}
			if !strings.HasPrefix(content, "// SPDX-License-Identifier: Apache-2.0") {
				add(rel, "missing-spdx")
			}
			if !strings.HasSuffix(rel, "_test.go") && strings.HasPrefix(content, "// SPDX-License-Identifier: Apache-2.0") && !strings.HasPrefix(content, "// SPDX-License-Identifier: Apache-2.0\n\n") {
				add(rel, "spdx-package-separator")
			}
			if strings.Contains(content, "Insecure"+"SkipVerify") && rel != allowedTLS {
				add(rel, "tls-verification-bypass")
			}
			if hasImportPath(data, "net/http") {
				add(rel, "http-client-import")
			}
		}
		return nil
	})
	if err != nil {
		add(root, "walk-error")
	}
	return results
}

func hasImportPath(source []byte, wanted string) bool {
	file, err := parser.ParseFile(token.NewFileSet(), "", source, parser.ImportsOnly)
	if err != nil {
		return false
	}
	for _, spec := range file.Imports {
		value, err := strconv.Unquote(spec.Path.Value)
		if err == nil && value == wanted {
			return true
		}
	}
	return false
}

func isPlainStringPolicyPackage(rel string) bool {
	if strings.HasPrefix(rel, "report/") || strings.HasPrefix(rel, "catalog/") || strings.HasPrefix(rel, "local/tlsconf/") {
		return true
	}
	for _, parserPackage := range []string{"local/nginxconfig/", "local/apacheconfig/", "local/haproxyconfig/", "local/opensslcnf/"} {
		if strings.HasPrefix(rel, parserPackage) {
			return true
		}
	}
	return false
}

var pinnedCycloneDXSchemaFiles = map[string]bool{
	"tools/schema/cyclonedx/bom-1.6.schema.json":  true,
	"tools/schema/cyclonedx/spdx.schema.json":     true,
	"tools/schema/cyclonedx/jsf-0.82.schema.json": true,
	"tools/schema/cyclonedx/LICENSE":              true,
}

func isPinnedCycloneDXSchema(path string) bool { return pinnedCycloneDXSchemaFiles[path] }

func checkDotImportPolicy(sourcePath string, source []byte) []string {
	f, err := parser.ParseFile(token.NewFileSet(), sourcePath, source, 0)
	if err != nil {
		return []string{"parse-error"}
	}
	var violations []string
	for _, imp := range f.Imports {
		value, _ := strconv.Unquote(imp.Path.Value)
		if imp.Name != nil && imp.Name.Name == "." && (value == "os" || value == "syscall" || value == "os/exec") {
			violations = append(violations, "dot-import-sensitive-package")
		}
	}
	return violations
}

func checkGlobPolicy(sourcePath string, source []byte) []string {
	rel := filepath.ToSlash(sourcePath)
	if !strings.HasPrefix(rel, "discover/") && !strings.HasPrefix(rel, "local/") {
		return nil
	}
	f, err := parser.ParseFile(token.NewFileSet(), sourcePath, source, 0)
	if err != nil {
		return []string{"parse-error"}
	}
	aliases := map[string]bool{}
	dotImports := map[string]bool{}
	forbidden := map[string]bool{"Glob": true, "Walk": true, "WalkDir": true}
	for _, imp := range f.Imports {
		value, _ := strconv.Unquote(imp.Path.Value)
		if value == "path/filepath" || value == "io/fs" {
			name := path.Base(value)
			if imp.Name != nil {
				name = imp.Name.Name
			}
			if name == "." {
				dotImports[value] = true
			} else {
				aliases[name] = true
			}
		}
	}
	var violations []string
	ast.Inspect(f, func(n ast.Node) bool {
		if selector, ok := n.(*ast.SelectorExpr); ok && forbidden[selector.Sel.Name] {
			if pkg, ok := selector.X.(*ast.Ident); ok && aliases[pkg.Name] {
				violations = append(violations, "forbidden-path-operation-in-discovery")
			}
		}
		if ident, ok := n.(*ast.Ident); ok && forbidden[ident.Name] {
			if dotImports["path/filepath"] || dotImports["io/fs"] {
				violations = append(violations, "forbidden-path-operation-in-discovery")
			}
		}
		return true
	})
	return violations
}

// discover/privilege.go reads process metadata from /proc; the socket file reads
// are also limited to /proc. Report output uses mode 0600 and is not an input.
var allowedFileOpenPaths = map[string]bool{
	"discover/sockets_linux.go": true,
	"discover/privilege.go":     true,
	"cli/reportfile.go":         true,
	"cli/input_unix.go":         true, // Final-component O_NOFOLLOW, fstat regular, bounded read.
	"cli/input_windows.go":      true, // FILE_FLAG_OPEN_REPARSE_POINT, handle stat, regular-file check, bounded read.
	"cli/input_other.go":        true, // Lstat, SameFile, regular-file check, bounded read.
}

// These exact files may call the injected dialer interface value named dialer.
// File opens remain forbidden in both probe packages.
var allowedProbeSocketDialPaths = map[string]bool{
	"probe/dns/dial.go":  true,
	"probe/quic/dial.go": true,
}

func checkExecPolicy(path string, source []byte) []string {
	f, err := parser.ParseFile(token.NewFileSet(), path, source, 0)
	if err != nil {
		return []string{"parse-error"}
	}
	aliases := map[string]string{}
	for _, imp := range f.Imports {
		value, _ := strconv.Unquote(imp.Path.Value)
		if value == "os/exec" {
			name := "exec"
			if imp.Name != nil {
				name = imp.Name.Name
			}
			aliases[name] = value
		}
	}
	var violations []string
	if len(aliases) > 0 && !strings.HasPrefix(filepath.ToSlash(path), "local/") {
		violations = append(violations, "exec-import-outside-local")
	}
	literalCalls := map[*ast.SelectorExpr]bool{}
	invalidCalls := map[*ast.SelectorExpr]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if literal, ok := n.(*ast.CompositeLit); ok {
			if selector, ok := literal.Type.(*ast.SelectorExpr); ok {
				pkg, ok := selector.X.(*ast.Ident)
				if ok && aliases[pkg.Name] == "os/exec" && selector.Sel.Name == "Cmd" {
					violations = append(violations, "exec-command-composite")
				}
			}
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || aliases[pkg.Name] != "os/exec" || (sel.Sel.Name != "Command" && sel.Sel.Name != "CommandContext") {
			return true
		}
		programArg := 0
		if sel.Sel.Name == "CommandContext" {
			programArg = 1
		}
		if len(call.Args) > programArg {
			lit, ok := call.Args[programArg].(*ast.BasicLit)
			if ok && lit.Kind == token.STRING {
				literalCalls[sel] = true
				return true
			}
		}
		invalidCalls[sel] = true
		return true
	})
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "Command" && sel.Sel.Name != "CommandContext") {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if ok && aliases[pkg.Name] == "os/exec" && !literalCalls[sel] && !invalidCalls[sel] {
			invalidCalls[sel] = true
		}
		return true
	})
	for range invalidCalls {
		violations = append(violations, "exec-program-not-literal")
	}
	return violations
}

func checkOpenPolicy(sourcePath string, source []byte) []string {
	f, err := parser.ParseFile(token.NewFileSet(), sourcePath, source, 0)
	if err != nil {
		return []string{"parse-error"}
	}
	aliases := map[string]bool{}
	for _, imp := range f.Imports {
		value, _ := strconv.Unquote(imp.Path.Value)
		if value == "os" {
			name := "os"
			if imp.Name != nil {
				name = imp.Name.Name
			}
			aliases[name] = true
		}
	}
	var violations []string
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || !aliases[pkg.Name] {
			return true
		}
		switch sel.Sel.Name {
		case "OpenRoot", "Open", "OpenFile", "ReadFile", "ReadDir", "Readlink", "DirFS":
			if !allowedFileOpenPaths[filepath.ToSlash(sourcePath)] && !isDiscoveryPathsFile(sourcePath) {
				violations = append(violations, "file-open-outside-approved-helper")
			}
		}
		return true
	})
	return violations
}

func checkProbeSocketPolicy(sourcePath string, source []byte) []string {
	rel := filepath.ToSlash(sourcePath)
	if !strings.HasPrefix(rel, "probe/dns/") && !strings.HasPrefix(rel, "probe/quic/") {
		return nil
	}
	f, err := parser.ParseFile(token.NewFileSet(), sourcePath, source, 0)
	if err != nil {
		return []string{"parse-error"}
	}
	aliases := map[string]bool{}
	dotImport := false
	for _, imp := range f.Imports {
		value, _ := strconv.Unquote(imp.Path.Value)
		if value != "net" {
			continue
		}
		if imp.Name != nil && imp.Name.Name == "." {
			dotImport = true
			continue
		}
		name := "net"
		if imp.Name != nil {
			name = imp.Name.Name
		}
		aliases[name] = true
	}
	var parents = map[ast.Node]ast.Node{}
	var stack []ast.Node
	ast.Inspect(f, func(node ast.Node) bool {
		if node == nil {
			stack = stack[:len(stack)-1]
			return false
		}
		if len(stack) > 0 {
			parents[node] = stack[len(stack)-1]
		}
		stack = append(stack, node)
		return true
	})
	var violations []string
	if dotImport {
		violations = append(violations, "net-dot-import")
	}
	forbiddenNetNames := map[string]bool{
		"Dialer": true, "ListenConfig": true, "Resolver": true, "DefaultResolver": true,
		"FileConn": true, "FilePacketConn": true, "FileListener": true,
	}
	ast.Inspect(f, func(node ast.Node) bool {
		selector, ok := node.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		name := selector.Sel.Name
		pkg, isPackage := selector.X.(*ast.Ident)
		if isPackage && aliases[pkg.Name] {
			if strings.HasPrefix(name, "Dial") || strings.HasPrefix(name, "Listen") || forbiddenNetNames[name] {
				violations = append(violations, "net-socket-api")
			}
			return true
		}
		if !strings.HasPrefix(name, "Dial") && !strings.HasPrefix(name, "Listen") {
			return true
		}
		call, called := parents[selector].(*ast.CallExpr)
		receiver, injected := selector.X.(*ast.Ident)
		if !allowedProbeSocketDialPaths[rel] || !called || call.Fun != selector || !injected || receiver.Name != "dialer" {
			violations = append(violations, "non-injected-socket-dial")
		}
		return true
	})
	return violations
}

func checkSyscallPolicy(sourcePath string, source []byte) []string {
	f, err := parser.ParseFile(token.NewFileSet(), sourcePath, source, 0)
	if err != nil {
		return []string{"parse-error"}
	}
	aliases := map[string]bool{}
	for _, imp := range f.Imports {
		value, _ := strconv.Unquote(imp.Path.Value)
		if value == "syscall" {
			name := "syscall"
			if imp.Name != nil {
				name = imp.Name.Name
			}
			aliases[name] = true
		}
	}
	if len(aliases) == 0 {
		return nil
	}
	var violations []string
	allowed := isDiscoveryPathsFile(sourcePath)
	ast.Inspect(f, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkg, ok := sel.X.(*ast.Ident)
		if !ok || !aliases[pkg.Name] {
			return true
		}
		switch sel.Sel.Name {
		case "Open", "Openat", "Readlinkat", "Syscall", "Syscall6", "RawSyscall", "RawSyscall6":
			if !allowed {
				violations = append(violations, "syscall-path-operation-outside-discover-paths")
			}
		}
		return true
	})
	return violations
}

func isDiscoveryPathsFile(sourcePath string) bool {
	matched, _ := path.Match("discover/paths*.go", filepath.ToSlash(sourcePath))
	return matched
}

// Each entry documents free-form output, wire data, or filesystem data that must remain string-valued.
var plainStringFieldAllowlist = map[string]string{
	// P3-F/G: source catalog metadata is free-form bibliographic text; IDs and anchors remain typed.
	"catalog.Source.Title":                          "human-readable source title",
	"catalog.Source.Publisher":                      "source publisher name",
	"catalog.Source.DocumentID":                     "source document identifier",
	"catalog.Source.Date":                           "source publication or registry update date",
	"catalog.Source.URL":                            "official source URL",
	"report.Scanner.Version":                        "build release version",
	"report.Scanner.Commit":                         "build commit identifier",
	"report.Scanner.CatalogVersion":                 "catalog release version",
	"report.Error.Message":                          "human-readable error detail",
	"report.Finding.Title":                          "human-readable finding title",
	"report.Finding.DocURL":                         "documentation URL",
	"report.Finding.Observed":                       "open-ended check evidence fields",
	"report.Target.ID":                              "dynamic target identifier",
	"report.Target.Address":                         "host, port, or file path",
	"report.Target.Name":                            "host or SNI name",
	"report.Target.Host":                            "optional operator host label",
	"report.StartTLSObservation.Greeting":           "server-supplied protocol greeting",
	"report.StartTLSObservation.EHLOExtensions":     "server-supplied SMTP extension names",
	"report.StartTLSObservation.Capabilities":       "server-supplied IMAP capability names",
	"report.Inventory.Hostname":                     "host name",
	"report.Inventory.Platform":                     "runtime OS and architecture",
	"report.Socket.Bind":                            "listening address",
	"report.Socket.Process":                         "process name from the host",
	"report.Socket.NetNS":                           "host namespace inode identifier",
	"report.Socket.Hint":                            "human-readable detection hint",
	"report.Socket.BannerPrefix":                    "sanitized wire banner prefix",
	"report.Socket.Targets":                         "dynamic target identifiers",
	"report.File.Path":                              "operator or discovered filesystem path",
	"report.File.Resolved":                          "resolved filesystem path",
	"report.Software.Package":                       "package manager package name",
	"report.Software.Version":                       "package version string",
	"report.Software.Hint":                          "human-readable software hint",
	"report.Unchecked.Subject":                      "dynamic host, path, or item identifier",
	"report.Unchecked.Detail":                       "human-readable unchecked detail",
	"report.Coverage.Notes":                         "human-readable coverage notes",
	"report.cbom.SerialNumber":                      "random RFC 4122 BOM identifier",
	"report.cbomComponent.Name":                     "observed algorithm or target protocol label",
	"report.cbomComponent.BOMRef":                   "BOM component reference",
	"report.cbomCryptoProperties.OID":               "algorithm object identifier",
	"report.cbomAlgorithm.ParameterSetIdentifier":   "algorithm parameter-set label",
	"report.cbomCertificate.SubjectName":            "observed certificate subject",
	"report.cbomCertificate.IssuerName":             "observed certificate issuer",
	"report.cbomCertificate.NotValidAfter":          "certificate validity timestamp",
	"report.cbomProtocol.CryptoRefs":                "BOM references to protocol algorithms",
	"report.cbomCipherSuite.Name":                   "observed TLS cipher suite name",
	"report.cbomDependency.Ref":                     "BOM component reference",
	"report.cbomDependency.DependsOn":               "BOM component references",
	"report.cbomComponent.Version":                  "scanner release version supplied to tool metadata",
	"tlsconf.Observation.CertPaths":                 "certificate paths handed to the x509-file audit",
	"tlsconf.Observation.CAPaths":                   "HAProxy CA certificate paths handed to the x509-file audit",
	"tlsconf.Observation.DHParamPaths":              "DH parameter file paths read through the audit helper",
	"tlsconf.Observation.OpenSSLSystemDefaultRef":   "OpenSSL section reference from configuration input",
	"tlsconf.Include.Path":                          "include path resolved through the audit helper",
	"tlsconf.Include.Section":                       "OpenSSL section active at the include point",
	"tlsconf.Observation.ServerRoot":                "Apache ServerRoot used as a relative include base",
	"tlsconf.Observation.CRTBase":                   "HAProxy crt-base used to resolve certificate paths",
	"tlsconf.Observation.CABase":                    "HAProxy ca-base used to resolve certificate paths",
	"report.cbomOccurrence.Location":                "local-audit evidence location",
	"report.cbomCertificate.SubjectPublicKeyRef":    "BOM reference to the public-key algorithm asset",
	"report.cbomCertificate.SignatureAlgorithmRef":  "BOM reference to the certificate signature algorithm",
	"report.cbomRelatedCryptoMaterial.AlgorithmRef": "BOM reference to the related public-key algorithm",
	"report.tlsBaselineObservation.SelectedGroup":   "TLS negotiated group from handshake observation",
	"report.tlsBaselineObservation.CipherSuite":     "TLS negotiated cipher-suite name",
	"report.tlsProbeObservation.Offered":            "TLS group name used by an individual probe",
	"report.tlsProbeObservation.SelectedGroup":      "TLS group selected by an individual probe",
	"report.tlsLeafObservation.Subject":             "observed certificate subject name",
	"report.tlsLeafObservation.Issuer":              "observed certificate issuer name",
	"report.tlsLeafObservation.KeyAlgorithm":        "observed public-key algorithm label",
	"report.tlsLeafObservation.SignatureAlgorithm":  "observed certificate signature algorithm label",
	"report.sshObservationData.Banner":              "observed SSH protocol banner",
	"report.sshObservationData.KEXOffered":          "observed SSH key-exchange names",
	"report.sshObservationData.HostKeysOffered":     "observed SSH host-key names",
	"report.sshObservationData.CiphersOffered":      "observed SSH cipher names",
	"catalog.Detection.Banners":                     "server-supplied or protocol banner prefixes",
	"catalog.Detection.ConfigFiles":                 "filesystem globs",
	"catalog.Detection.RootOnly":                    "filesystem globs",
	"catalog.Detection.Roots":                       "filesystem roots",
	"catalog.Detection.Packages":                    "package manager names",
	"catalog.Detection.Binaries":                    "binary names",
	"catalog.PortHint.Hint":                         "human-readable port hint",
	"catalog.Tool.Name":                             "operator-facing tool label",
	"catalog.Check.Title":                           "human-readable check title",
	"catalog.ReasonSpec.Summary":                    "human-readable reason summary",
	"catalog.ReasonSpec.Notes":                      "human-readable profile-specific guidance",
	"catalog.Finding.Observed":                      "open-ended check evidence fields",
	"tlsconf.ConfCommand.Values":                    "in-memory directive arguments; parser never emits these values",
}

func checkPlainStringFieldPolicy(sourcePath string, source []byte) []string {
	f, err := parser.ParseFile(token.NewFileSet(), sourcePath, source, 0)
	if err != nil {
		return []string{"parse-error"}
	}
	pkg := f.Name.Name
	selectedCatalog := map[string]bool{"Detection": true, "PortHint": true, "Tool": true, "Check": true, "ReasonSpec": true, "Finding": true, "Source": true}
	var violations []string
	for _, decl := range f.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.TYPE {
			continue
		}
		for _, spec := range gen.Specs {
			typeSpec := spec.(*ast.TypeSpec)
			if pkg == string(CatalogPackageName) && !selectedCatalog[typeSpec.Name.Name] {
				continue
			}
			st, ok := typeSpec.Type.(*ast.StructType)
			if !ok {
				continue
			}
			violations = append(violations, inspectPlainStringFields(pkg, typeSpec.Name.Name, st)...)
		}
	}
	return violations
}

func inspectPlainStringFields(pkg, path string, st *ast.StructType) []string {
	var violations []string
	for _, key := range collectPlainStringFields(pkg, path, st) {
		if strings.TrimSpace(plainStringFieldAllowlist[key]) == "" {
			violations = append(violations, "unallowlisted-string-field:"+key)
		}
	}
	return violations
}

func collectPlainStringFields(pkg, path string, st *ast.StructType) []string {
	var fields []string
	for _, field := range st.Fields.List {
		var names []string
		if len(field.Names) > 0 {
			for _, ident := range field.Names {
				names = append(names, ident.Name)
			}
		} else if ident, ok := field.Type.(*ast.Ident); ok {
			names = append(names, ident.Name)
		} else if pointer, ok := field.Type.(*ast.StarExpr); ok {
			if ident, ok := pointer.X.(*ast.Ident); ok {
				names = append(names, ident.Name)
			}
		}
		for _, name := range names {
			if name == "" || !ast.IsExported(name) {
				continue
			}
			fieldPath := path + "." + name
			if isPlainStringField(field.Type) {
				fields = append(fields, pkg+"."+fieldPath)
			}
			if nested := structType(field.Type); nested != nil {
				fields = append(fields, collectPlainStringFields(pkg, fieldPath, nested)...)
			}
		}
	}
	return fields
}

func structType(expr ast.Expr) *ast.StructType {
	switch typ := expr.(type) {
	case *ast.StructType:
		return typ
	case *ast.StarExpr:
		return structType(typ.X)
	case *ast.ArrayType:
		return structType(typ.Elt)
	case *ast.MapType:
		return structType(typ.Value)
	default:
		return nil
	}
}

func isPlainStringField(expr ast.Expr) bool {
	switch typ := expr.(type) {
	case *ast.Ident:
		return typ.Name == "string"
	case *ast.StarExpr:
		return isPlainStringField(typ.X)
	case *ast.ArrayType:
		ident, ok := typ.Elt.(*ast.Ident)
		return ok && ident.Name == "string"
	case *ast.MapType:
		key, keyOK := typ.Key.(*ast.Ident)
		value, valueOK := typ.Value.(*ast.Ident)
		return (keyOK && key.Name == "string") || (valueOK && value.Name == "string")
	default:
		return false
	}
}

func publicDomainAllowed(domain string) bool {
	for _, allowed := range []string{
		"example.org", "example.com", "example.net", "invalid", "github.com", "gitlab.com", "json-schema.org",
		"openssh.com", "libssh.org", "apache.org", "postfix.org", "cyclonedx.org", "datatracker.ietf.org", "golang.org", "rfc-editor.org",
		"nginx.org", "haproxy.org", "openssl.org", "openldap.org", "man7.org", "postgresql.org", "dev.mysql.com", "strongswan.org",
		"openvpn.net",
	} {
		if domain == allowed || strings.HasSuffix(domain, "."+allowed) {
			return true
		}
	}
	for _, allowed := range []string{
		"webdeploy.it", "pqcmap.org", "www.w3.org", "analytics.inwd.org", "schema.org", "doc.dovecot.org",
		"www.sitemaps.org", "www.contributor-covenant.org", "creativecommons.org",
		"words.filippo.io",     // Valsorda source cited by the current catalog.
		"media.defense.gov",    // NSA advisory PDF cited by the current catalog.
		"www.cnss.gov",         // CNSS policies index cited by the current catalog.
		"csrc.nist.gov",        // FIPS and CSOR records cited by the catalog.
		"www.iana.org",         // DNSSEC and DS registries cited by the catalog.
		"bind9.readthedocs.io", // DNSSEC policy guide cited by the DNS checks.
		"knot.pages.nic.cz",    // Knot DNS configuration reference cited by the DNS checks.
		"doc.powerdns.com",     // PowerDNS DNSSEC and pdnsutil manuals cited by the DNS checks.
		"manpages.debian.org",  // opendkim-genkey manual cited by the DKIM checks.
		"docs.rspamd.com",      // Rspamd DKIM key guide cited by the DKIM checks.
		"www.stalwart.email",   // Stalwart DKIM documentation cited by the DKIM checks.
	} {
		if domain == allowed {
			return true
		}
	}
	return false
}

var closedLiteralExemptions = map[string]string{
	// Phase 3 stream A: external group and protocol spellings shared with existing wire parsers/tests.
	"MLKEM1024":                          "TLS group alias input accepted by the tlsconf parser; legacy TLS observations and tests use this spelling",
	"P-256":                              "TLS group alias input accepted by the tlsconf parser; existing TLS and JWKS observations use this spelling",
	"P-384":                              "TLS group alias input accepted by the tlsconf parser; existing TLS observations and tests use this spelling",
	"P-521":                              "TLS group alias input accepted by the tlsconf parser; existing TLS observations and tests use this spelling",
	"tls1.2":                             "NGINX/Caddy protocol alias accepted by the typed catalog TLS version parser",
	"tls1.3":                             "NGINX/Caddy protocol alias accepted by the typed catalog TLS version parser",
	"explicit":                           "existing OpenSSH test fixture label; separate from tlsconf.ValueExplicit evidence",
	"2.0":                                "Caddy version fixture in discover/software/software_test.go",
	"ed25519":                            "DKIM key-type token parsed by probe/dkim (P3-C allowlist)",
	"RSA":                                "JWK key-type wire value parsed in local/jwks/jwks.go",
	"mlkem768nistp256-sha256":            "SSH KEX default wire name in local/sshdconfig/defaults.go",
	"mlkem1024nistp384-sha384":           "SSH KEX wire name in checks/ssh and test fixtures",
	"DSA":                                "X.509 DSA labels in probe/tlsprobe and checks/tls",
	"ECDSA P-256":                        "X.509 public-key algorithm label in certificate findings",
	"ECDSA P-384":                        "X.509 public-key algorithm label in certificate findings",
	"ECDSA P-521":                        "X.509 public-key algorithm label in certificate findings",
	"Ed25519":                            "public-key algorithm label in SSH and TLS observations",
	"ML-DSA-44":                          "public-key algorithm label in report evidence",
	"ML-DSA-65":                          "public-key algorithm label in report evidence",
	"ML-DSA-87":                          "public-key algorithm label in report evidence",
	"SecP256r1MLKEM768":                  "TLS named-group wire value parsed from handshake observations",
	"SecP384r1MLKEM1024":                 "TLS named-group wire value parsed from handshake observations",
	"X25519":                             "TLS named-group wire value parsed from handshake observations",
	"X25519MLKEM768":                     "TLS named-group wire value parsed from handshake observations",
	"mail":                               "pre-existing mail protocol labels in fixtures; distinct from nginx mail-block parser state",
	"mlkem768x25519-sha256":              "SSH KEX wire name emitted by OpenSSH and parsed by probe/sshprobe",
	"sntrup761x25519-sha512":             "SSH KEX wire name emitted by OpenSSH and parsed by probe/sshprobe",
	"ssh-mldsa44-ed25519":                "SSH host-key wire name emitted by OpenSSH and parsed by probe/sshprobe",
	"sha256":                             "DKIM hash token parsed by probe/dkim (P3-C allowlist)",
	"sk-ecdsa-sha2-nistp256@openssh.com": "OpenSSH security-key host-key wire name in checks/ssh and sshdconfig",
	"sk-ssh-ed25519@openssh.com":         "OpenSSH security-key host-key wire name in checks/ssh and sshdconfig",
}

func TestPublicDomainAllowlist(t *testing.T) {
	for _, domain := range []string{"example.org", "api.example.com", "host.invalid", "github.com", "json-schema.org", "openssh.com", "www.openssh.com", "libssh.org", "www.apache.org", "postfix.org", "www.postfix.org", "cyclonedx.org", "api.cyclonedx.org", "datatracker.ietf.org", "golang.org", "rfc-editor.org", "docs.strongswan.org", "docs2.strongswan.org", "webdeploy.it", "pqcmap.org", "www.w3.org", "analytics.inwd.org", "schema.org", "doc.dovecot.org", "www.sitemaps.org", "www.contributor-covenant.org", "creativecommons.org", "words.filippo.io", "media.defense.gov", "www.cnss.gov", "csrc.nist.gov", "www.iana.org"} {
		if !publicDomainAllowed(domain) {
			t.Errorf("approved domain rejected: %s", domain)
		}
	}
	for _, domain := range []string{"service.example." + "dev", "host.private.test", "sub." + "webdeploy.it", "host." + "webdeploy.it", "evil." + "pqcmap.org", "other." + "w3." + "org", "other." + "inwd." + "org", "other." + "schema." + "org", "other." + "sitemaps." + "org", "other." + "contributor-covenant." + "org", "contributor-covenant." + "org", "sub." + "creativecommons." + "org", "sub." + "media.defense.gov", "sub." + "www.cnss.gov", "sub." + "csrc.nist.gov", "sub." + "www.iana.org", "filippo." + "io", "sub." + "openssh." + "org"} {
		if publicDomainAllowed(domain) {
			t.Errorf("unapproved domain accepted: %s", domain)
		}
	}
}

func TestScanTreeReportsPolicyViolations(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"domain.txt":           "service.example." + "dev",
		"shared.txt":           "100." + "64.1.2",
		"ula.txt":              "fd" + "00::1",
		"no-spdx.go":           "package bad\n",
		"command.go":           "// SPDX-License-Identifier: Apache-2.0\npackage bad\nimport " + "\"os/" + "exec\"",
		"no-spdx-separator.go": "// SPDX-License-Identifier: Apache-2.0\npackage bad\n",
		"tools/schema/cyclonedx/bom-1.6.schema.json": "reference vendor.example." + "dev",
		"tools/schema/cyclonedx/README.md":           "reference readme.example." + "dev",
	}
	for name, contents := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]bool{
		"domain.txt:unapproved-domain":                       false,
		"tools/schema/cyclonedx/README.md:unapproved-domain": false,
		"shared.txt:private-address":                         false,
		"ula.txt:private-address":                            false,
		"no-spdx.go:missing-spdx":                            false,
		"no-spdx-separator.go:spdx-package-separator":        false,
		"command.go:exec-import-outside-local":               false,
	}
	for _, result := range scanTree(root) {
		if result.visited {
			continue
		}
		key := result.path + ":" + result.rule
		if _, ok := want[key]; ok {
			want[key] = true
		}
	}
	for key, found := range want {
		if !found {
			t.Errorf("scanTree did not report %s", key)
		}
	}
	if !want["tools/schema/cyclonedx/README.md:unapproved-domain"] {
		t.Fatal("repository-owned schema README domain was skipped")
	}
}

func TestDomainTokenIsCaseSensitiveAndTLDRestricted(t *testing.T) {
	for _, text := range []string{"catalog.Default", "Example.org", "host.invalid"} {
		if match := domainToken.FindString(text); match != "" {
			t.Errorf("domain regex matched %q in %q", match, text)
		}
	}
	for _, text := range []string{"example.org", "service.example." + "dev"} {
		if match := domainToken.FindString(text); match == "" {
			t.Errorf("domain regex missed %q", text)
		}
	}
	govHost := "agency." + "gov"
	if match := domainToken.FindString(govHost); match != govHost {
		t.Fatalf("domain regex missed .gov host: %q", match)
	}
}

func TestProbeSocketPolicyAllowsOnlyInjectedDialerMethods(t *testing.T) {
	for _, sourcePath := range []string{"probe/dns/dial.go", "probe/quic/dial.go"} {
		source := []byte("package probe\ntype dialer interface { DialContext() }\nfunc f(dialer dialer) { dialer.DialContext() }\n")
		if got := checkProbeSocketPolicy(sourcePath, source); len(got) != 0 {
			t.Errorf("injected dialer rejected at %s: %v", sourcePath, got)
		}
		fileOpen := []byte("package probe\nimport \"os\"\nfunc f() { _, _ = os.Open(\"/etc/passwd\") }\n")
		if got := checkOpenPolicy(sourcePath, fileOpen); len(got) == 0 {
			t.Errorf("file open accepted at %s", sourcePath)
		}
	}
	interfaceCall := []byte("package probe\ntype dialer interface { DialContext() }\nfunc f(dialer dialer) { dialer.DialContext() }\n")
	if got := checkProbeSocketPolicy("probe/dns/probe.go", interfaceCall); len(got) == 0 {
		t.Fatal("injected dialer call accepted outside dial.go")
	}
	for _, tc := range []struct{ name, body string }{
		{"Dial", `var _ = net.Dial`},
		{"DialContext", `var _ = net.DialContext`},
		{"DialTimeout", `var _ = net.DialTimeout`},
		{"DialTCP", `var _ = net.DialTCP`},
		{"DialUDP", `var _ = net.DialUDP`},
		{"DialIP", `var _ = net.DialIP`},
		{"DialUnix", `var _ = net.DialUnix`},
		{"Listen", `var _ = net.Listen`},
		{"ListenPacket", `var _ = net.ListenPacket`},
		{"ListenTCP", `var _ = net.ListenTCP`},
		{"ListenUDP", `var _ = net.ListenUDP`},
		{"ListenIP", `var _ = net.ListenIP`},
		{"ListenMulticastUDP", `var _ = net.ListenMulticastUDP`},
		{"Dialer composite", `var _ = net.Dialer{}`},
		{"Dialer method call", `func f() { (&net.Dialer{}).DialContext(nil, "tcp", "example.org:443") }`},
		{"ListenConfig", `var _ = net.ListenConfig{}`},
		{"Resolver", `var _ = net.Resolver{}`},
		{"DefaultResolver", `func f() { _, _ = net.DefaultResolver.LookupNS(nil, "example.org") }`},
		{"Resolver method", `func f() { _, _ = (&net.Resolver{}).LookupNS(nil, "example.org") }`},
		{"FileConn", `var _ = net.FileConn`},
		{"FilePacketConn", `var _ = net.FilePacketConn`},
		{"FileListener", `var _ = net.FileListener`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := []byte("package probe\nimport \"net\"\n" + tc.body + "\n")
			if got := checkProbeSocketPolicy("probe/quic/dial.go", source); len(got) == 0 {
				t.Fatalf("net API form accepted: %s", tc.name)
			}
		})
	}
	dotImport := []byte("package probe\nimport . \"net\"\nfunc f() { DialContext() }\n")
	if got := checkProbeSocketPolicy("probe/dns/dial.go", dotImport); len(got) == 0 {
		t.Fatal("dot-imported net API accepted")
	}
}

func TestPrivateAddressPatternsCoverSharedAndULA(t *testing.T) {
	shared := "100." + "64.0.0.0/10"
	ula := "fd" + "00::1"
	if !privateIPv4.MatchString(shared) {
		t.Fatal("shared address range not detected")
	}
	if !privateIPv6.MatchString(ula) {
		t.Fatal("ULA address not detected")
	}
}

func TestApacheLicenseTextIsUnmodified(t *testing.T) {
	data := mustRead(t, filepath.Join("..", "..", "LICENSE"))
	sum := sha256.Sum256(data)
	if got := hex.EncodeToString(sum[:]); got != "074e6e32c86a4c0ef8b3ed25b721ca23aca83df277cd88106ef7177c354615ff" {
		t.Fatalf("LICENSE hash %s", got)
	}
}

func TestGoldenReportsContainNoSecrets(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	files, err := filepath.Glob(filepath.Join(root, "testdata", "golden", "*.json"))
	if err != nil || len(files) == 0 {
		t.Fatalf("golden reports: %v", err)
	}
	privateKey := regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	longBase64 := regexp.MustCompile(`[A-Za-z0-9+/]{45,}={0,2}`)
	for _, name := range files {
		data := mustRead(t, name)
		if privateKey.Match(data) {
			t.Errorf("private key marker in %s", name)
		}
		var document any
		if err := json.Unmarshal(data, &document); err != nil {
			t.Errorf("invalid JSON %s: %v", name, err)
			continue
		}
		walkStrings(document, "", func(key, value string) {
			if key != string(catalog.EvidenceSHA256) && longBase64.MatchString(value) {
				t.Errorf("long base64 value outside fingerprint in %s", name)
			}
		})
	}
}

func walkStrings(value any, key string, visit func(string, string)) {
	switch v := value.(type) {
	case map[string]any:
		for childKey, child := range v {
			walkStrings(child, childKey, visit)
		}
	case []any:
		for _, child := range v {
			walkStrings(child, key, visit)
		}
	case string:
		visit(key, v)
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestExecAndOpenPolicyRejectPlantedViolations(t *testing.T) {
	badExec := []byte("package bad\nimport \"os/exec\"\nfunc f(program string) { exec.Command(program) }\n")
	if got := checkExecPolicy("discover/planted.go", badExec); len(got) < 2 {
		t.Fatalf("exec rule missed planted import/program violation: %v", got)
	}
	badOpen := []byte("package bad\nimport \"os\"\nfunc f() { _, _ = os.Open(\"/etc/passwd\") }\n")
	if got := checkOpenPolicy("local/planted.go", badOpen); len(got) == 0 {
		t.Fatalf("open rule missed planted violation: %v", got)
	}
	visited := 0
	for _, result := range scanTree(filepath.Clean(filepath.Join("..", ".."))) {
		if result.visited {
			visited++
		}
	}
	if visited == 0 {
		t.Fatal("policy scanner visited zero files")
	}
	t.Logf("policy self-tests caught planted exec and file-open violations; scanner visited %d files", visited)
}

func TestSyscallPathPolicyRejectsPlantedViolations(t *testing.T) {
	planted := []byte("package bad\nimport \"syscall\"\nfunc f() { syscall.Open(\"x\", 0, 0); syscall.Openat(0, \"x\", 0, 0); syscall.Readlinkat(0, \"x\", nil); syscall.Syscall(0, 0, 0, 0); syscall.Syscall6(0, 0, 0, 0, 0, 0, 0); syscall.RawSyscall(0, 0, 0, 0); syscall.RawSyscall6(0, 0, 0, 0, 0, 0, 0) }\n")
	if got := checkSyscallPolicy("discover/planted.go", planted); len(got) != 7 {
		t.Fatalf("syscall rule caught %d planted violations, want 7: %v", len(got), got)
	}
	if got := checkSyscallPolicy("discover/paths_linux.go", planted); len(got) != 0 {
		t.Fatalf("syscall rule rejected paths implementation: %v", got)
	}
	if got := checkOpenPolicy("discover/paths_linux.go", []byte("package discover\nimport \"os\"\nfunc f() { _, _ = os.Open(\"x\") }\n")); len(got) != 0 {
		t.Fatalf("os open rule rejected paths implementation: %v", got)
	}
	visited := 0
	for _, result := range scanTree(filepath.Clean(filepath.Join("..", ".."))) {
		if result.visited {
			visited++
		}
	}
	if visited == 0 {
		t.Fatal("policy scanner visited zero files")
	}
}

func TestPolicyRejectsMethodValuesNewOpenAPIsAndExecCommandLiterals(t *testing.T) {
	openSource := []byte("package bad\nimport o \"os\"\nfunc f() { _ = o.Open; _ = o.ReadFile; _ = o.ReadDir; _ = o.Readlink; _ = o.DirFS }\n")
	if got := checkOpenPolicy("local/planted.go", openSource); len(got) != 5 {
		t.Fatalf("os method and path APIs caught %d violations, want 5: %v", len(got), got)
	}
	syscallSource := []byte("package bad\nimport sc \"syscall\"\nfunc f() { _ = sc.Open; _ = sc.Openat; _ = sc.Readlinkat; _ = sc.Syscall; _ = sc.Syscall6; _ = sc.RawSyscall; _ = sc.RawSyscall6 }\n")
	if got := checkSyscallPolicy("discover/planted.go", syscallSource); len(got) != 7 {
		t.Fatalf("syscall method values caught %d violations, want 7: %v", len(got), got)
	}
	execSource := []byte("package bad\nimport \"os/exec\"\nfunc f() { _ = exec.Cmd{Path: \"tool\"} }\n")
	if got := checkExecPolicy("local/planted.go", execSource); len(got) != 1 || got[0] != "exec-command-composite" {
		t.Fatalf("exec.Cmd literal violations: %v", got)
	}
	execMethod := []byte("package bad\nimport \"os/exec\"\nfunc f() { _ = exec.Command }\n")
	if got := checkExecPolicy("local/planted.go", execMethod); len(got) != 1 || got[0] != "exec-program-not-literal" {
		t.Fatalf("exec method value violations: %v", got)
	}
	execContext := []byte("package local\nimport (\"context\"; \"os/exec\")\nfunc f(ctx context.Context, program string) { _ = exec.CommandContext(ctx, program) }\n")
	if got := checkExecPolicy("local/planted.go", execContext); len(got) != 1 || got[0] != "exec-program-not-literal" {
		t.Fatalf("exec.CommandContext variable program violations: %v", got)
	}
	execContextLiteral := []byte("package local\nimport (\"context\"; \"os/exec\")\nfunc f(ctx context.Context) { _ = exec.CommandContext(ctx, \"/usr/bin/tool\") }\n")
	if got := checkExecPolicy("local/planted.go", execContextLiteral); len(got) != 0 {
		t.Fatalf("exec.CommandContext literal program rejected: %v", got)
	}
	visited := 0
	for _, result := range scanTree(filepath.Clean(filepath.Join("..", ".."))) {
		if result.visited {
			visited++
		}
	}
	if visited == 0 {
		t.Fatal("policy scanner visited zero files")
	}
}

func TestPlainStringFieldPolicyRejectsUnlistedFields(t *testing.T) {
	reportSource := []byte("package report\ntype Planted struct { Label string }\n")
	if got := checkPlainStringFieldPolicy("report/planted.go", reportSource); len(got) != 1 || got[0] != "unallowlisted-string-field:report.Planted.Label" {
		t.Fatalf("report field violations: %v", got)
	}
	catalogSource := []byte("package catalog\ntype Tool struct { Label string }\n")
	if got := checkPlainStringFieldPolicy("catalog/planted.go", catalogSource); len(got) != 1 || got[0] != "unallowlisted-string-field:catalog.Tool.Label" {
		t.Fatalf("catalog field violations: %v", got)
	}
}

func TestPlainStringFieldPolicyRecursesIntoAnonymousStructs(t *testing.T) {
	source := []byte("package report\ntype Nested struct { Parent struct { Label string } }\n")
	got := checkPlainStringFieldPolicy("report/nested.go", source)
	if len(got) != 1 || got[0] != "unallowlisted-string-field:report.Nested.Parent.Label" {
		t.Fatalf("nested field violations: %v", got)
	}
	mapSource := []byte("package report\ntype NestedMap struct { Values map[string]struct { Label string } }\n")
	got = checkPlainStringFieldPolicy("report/nested_map.go", mapSource)
	if len(got) != 2 || !containsPolicyViolation(got, "unallowlisted-string-field:report.NestedMap.Values") || !containsPolicyViolation(got, "unallowlisted-string-field:report.NestedMap.Values.Label") {
		t.Fatalf("map value field violations: %v", got)
	}
}

func containsPolicyViolation(violations []string, expected string) bool {
	for _, violation := range violations {
		if violation == expected {
			return true
		}
	}
	return false
}

func TestPlainStringFieldAllowlistHasNoStaleEntries(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	existing := map[string]bool{}
	selectedCatalog := map[string]bool{"Detection": true, "PortHint": true, "Tool": true, "Check": true, "ReasonSpec": true, "Finding": true, "Source": true}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
			return walkErr
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		pkgPath := filepath.ToSlash(rel)
		if !isPlainStringPolicyPackage(pkgPath) {
			return nil
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		pkg := file.Name.Name
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, raw := range gen.Specs {
				typeSpec := raw.(*ast.TypeSpec)
				if pkg == string(CatalogPackageName) && !selectedCatalog[typeSpec.Name.Name] {
					continue
				}
				st, ok := typeSpec.Type.(*ast.StructType)
				if !ok {
					continue
				}
				for _, key := range collectPlainStringFields(pkg, typeSpec.Name.Name, st) {
					existing[key] = true
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for key := range plainStringFieldAllowlist {
		if !existing[key] {
			t.Errorf("stale plain-string allowlist entry %s", key)
		}
	}
}

func closedSetDefinitions(root string) (map[string]bool, map[string]map[int]bool) {
	stringTypes := map[string]bool{}
	closed := map[string]bool{}
	constPositions := map[string]map[int]bool{}
	set := token.NewFileSet()
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		file, err := parser.ParseFile(set, path, nil, 0)
		if err != nil {
			return nil
		}
		pkg := file.Name.Name
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.TYPE {
				continue
			}
			for _, spec := range gen.Specs {
				ts := spec.(*ast.TypeSpec)
				base, ok := ts.Type.(*ast.Ident)
				if ok && base.Name == "string" {
					stringTypes[pkg+"."+ts.Name.Name] = true
				}
			}
		}
		return nil
	})
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		fileSet := token.NewFileSet()
		file, err := parser.ParseFile(fileSet, path, nil, 0)
		if err != nil {
			return nil
		}
		pkg := file.Name.Name
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.CONST {
				continue
			}
			for _, raw := range gen.Specs {
				spec := raw.(*ast.ValueSpec)
				typ, ok := spec.Type.(*ast.Ident)
				if !ok || !stringTypes[pkg+"."+typ.Name] {
					continue
				}
				for _, expr := range spec.Values {
					lit, ok := expr.(*ast.BasicLit)
					if !ok || lit.Kind != token.STRING {
						continue
					}
					value, err := strconv.Unquote(lit.Value)
					if err != nil || value == "" {
						continue
					}
					closed[value] = true
					if constPositions[path] == nil {
						constPositions[path] = map[int]bool{}
					}
					constPositions[path][fileSet.File(lit.Pos()).Offset(lit.Pos())] = true
				}
			}
		}
		return nil
	})
	return closed, constPositions
}

func scanClosedSetLiterals(root string, closed map[string]bool, enumConstPositions map[string]map[int]bool) []violation {
	return scanClosedSetLiteralsWithExemptions(root, closed, enumConstPositions, closedLiteralExemptions)
}

func scanClosedSetLiteralsWithExemptions(root string, closed map[string]bool, enumConstPositions map[string]map[int]bool, exemptions map[string]string) []violation {
	var violations []violation
	_ = filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, path, nil, 0)
		if err != nil {
			return nil
		}
		parents := map[ast.Node]ast.Node{}
		var stack []ast.Node
		ast.Inspect(file, func(n ast.Node) bool {
			if n == nil {
				stack = stack[:len(stack)-1]
				return false
			}
			if len(stack) > 0 {
				parents[n] = stack[len(stack)-1]
			}
			stack = append(stack, n)
			return true
		})
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			offset := set.File(lit.Pos()).Offset(lit.Pos())
			if enumConstPositions[path][offset] {
				return true
			}
			value, err := strconv.Unquote(lit.Value)
			if err != nil || !closed[value] {
				return true
			}
			rel := filepath.ToSlash(strings.TrimPrefix(path, root+string(os.PathSeparator)))
			cbomProduction := strings.HasPrefix(rel, "report/cbom") && strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go")
			if exemptions[value] != "" && !cbomProduction {
				return true
			}
			parent := parents[lit]
			if _, ok := parent.(*ast.ImportSpec); ok {
				return true
			}
			if kv, ok := parent.(*ast.KeyValueExpr); ok && kv.Key == lit {
				return true
			}
			if idx, ok := parent.(*ast.IndexExpr); ok && idx.Index == lit {
				return true
			}
			violations = append(violations, violation{path: rel, rule: "raw-closed-set-literal:" + value})
			return true
		})
		return nil
	})
	return violations
}

func TestClosedSetLiteralCheckerRejectsPlantedValue(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	closed, consts := closedSetDefinitions(root)
	planted := t.TempDir()
	if err := os.WriteFile(filepath.Join(planted, "bad.go"), []byte("package bad\nfunc f() string { return \"tls\" }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got := scanClosedSetLiterals(planted, closed, consts)
	if len(got) != 1 || got[0].rule != "raw-closed-set-literal:tls" {
		t.Fatalf("planted enum literals: %v", got)
	}
}

func TestClosedSetLiteralCheckerRejectsCrossPackageLiterals(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	closed, consts := closedSetDefinitions(root)
	planted := t.TempDir()
	source := []byte("package cli\nimport \"github.com/WEBDEPLOY-Srl/pqcmap/report\"\ntype baseline struct { Result string }\nfunc f(obs struct { Baseline baseline }) bool { _ = report.Unchecked{Reason: \"unreachable\"}; return obs.Baseline.Result == \"accepted\" }\n")
	if err := os.WriteFile(filepath.Join(planted, "bad.go"), source, 0o600); err != nil {
		t.Fatal(err)
	}
	got := scanClosedSetLiterals(planted, closed, consts)
	values := map[string]bool{}
	for _, item := range got {
		values[item.rule] = true
	}
	for _, value := range []string{"unreach" + "able", "accept" + "ed"} {
		if !values["raw-closed-set-literal:"+value] {
			t.Errorf("cross-package literal %q was not detected: %v", value, got)
		}
	}
}

func TestClosedSetExemptionsDoNotCoverCBOMProductionFiles(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "report", "cbom_planted.go")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	source := []byte("package report\nfunc planted() string { return \"X25519\" }\n")
	if err := os.WriteFile(path, source, 0o600); err != nil {
		t.Fatal(err)
	}
	closed, consts := closedSetDefinitions(filepath.Clean(filepath.Join("..", "..")))
	got := scanClosedSetLiterals(root, closed, consts)
	if len(got) != 1 || got[0].rule != "raw-closed-set-literal:X25519" {
		t.Fatalf("CBOM production exemption suppressed raw literal: %v", got)
	}
}

func TestEveryClosedLiteralExemptionHasARealRepositoryHit(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	closed, consts := closedSetDefinitions(root)
	values := make([]string, 0, len(closedLiteralExemptions))
	for value := range closedLiteralExemptions {
		values = append(values, value)
	}
	sort.Strings(values)
	for _, value := range values {
		justification := closedLiteralExemptions[value]
		t.Run(value, func(t *testing.T) {
			delete(closedLiteralExemptions, value)
			defer func() { closedLiteralExemptions[value] = justification }()
			for _, item := range scanClosedSetLiterals(root, closed, consts) {
				if item.rule == "raw-closed-set-literal:"+value && item.path != "internal/policy/policy_test.go" {
					return
				}
			}
			t.Fatalf("exemption %q has no non-policy source hit", value)
		})
	}
}

func TestPolicyRejectsDotImportsOfSensitivePackages(t *testing.T) {
	for _, importPath := range []string{"os", "syscall", "os/exec"} {
		t.Run(importPath, func(t *testing.T) {
			source := []byte("package planted\nimport . \"" + importPath + "\"\nfunc f() {}\n")
			if got := checkDotImportPolicy("cli/planted.go", source); len(got) != 1 {
				t.Fatalf("dot import %s violations: %v", importPath, got)
			}
		})
	}
}

func TestPolicyRejectsEachRawSyscallOutsidePaths(t *testing.T) {
	calls := map[string]string{
		"Syscall":     "syscall.Syscall(0, 0, 0, 0)",
		"Syscall6":    "syscall.Syscall6(0, 0, 0, 0, 0, 0, 0)",
		"RawSyscall":  "syscall.RawSyscall(0, 0, 0, 0)",
		"RawSyscall6": "syscall.RawSyscall6(0, 0, 0, 0, 0, 0, 0)",
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			source := []byte("package bad\nimport \"syscall\"\nfunc f() { " + call + " }\n")
			if got := checkSyscallPolicy("local/planted.go", source); len(got) != 1 {
				t.Fatalf("%s violations: %v", name, got)
			}
		})
	}
}

func TestPolicyRejectsFilepathGlobInDiscoveryAndLocal(t *testing.T) {
	for _, tc := range []struct{ path, importDecl, receiver string }{
		{"discover/names.go", `"path/filepath"`, "filepath"},
		{"local/input.go", `fp "path/filepath"`, "fp"},
	} {
		source := []byte("package planted\nimport " + tc.importDecl + "\nfunc f() { _, _ = " + tc.receiver + ".Glob(\"*.conf\") }\n")
		if got := checkGlobPolicy(tc.path, source); len(got) != 1 {
			t.Fatalf("%s glob violations: %v", tc.path, got)
		}
	}
}

func TestPolicyRejectsDirectoryWalkersAndFSGlob(t *testing.T) {
	for _, tc := range []struct{ path, importDecl, expression string }{
		{"discover/walk.go", `"path/filepath"`, `filepath.Walk`},
		{"discover/walkdir.go", `"path/filepath"`, `filepath.WalkDir`},
		{"discover/fswalkdir.go", `"io/fs"`, `fs.WalkDir`},
		{"discover/fsglob.go", `"io/fs"`, `fs.Glob`},
		{"local/aliased.go", `f "io/fs"`, `f.WalkDir`},
	} {
		t.Run(tc.path, func(t *testing.T) {
			source := []byte("package planted\nimport " + tc.importDecl + "\nvar _ = " + tc.expression + "\n")
			if got := checkGlobPolicy(tc.path, source); len(got) != 1 {
				t.Fatalf("path operation violations: %v", got)
			}
		})
	}
	source := []byte("package planted\nimport . \"io/fs\"\nvar _ = WalkDir\n")
	if got := checkGlobPolicy("local/dotimport.go", source); len(got) != 1 {
		t.Fatalf("io/fs dot-import WalkDir violations: %v", got)
	}
	source = []byte("package planted\nimport . \"io/fs\"\nvar _ = Glob\n")
	if got := checkGlobPolicy("local/dotimport-glob.go", source); len(got) != 1 {
		t.Fatalf("io/fs dot-import Glob violations: %v", got)
	}
}

func TestEachRawSyscallIsRejectedOutsidePaths(t *testing.T) {
	for _, tc := range []struct{ name, call string }{
		{"Syscall", "syscall.Syscall(0, 0, 0, 0)"},
		{"Syscall6", "syscall.Syscall6(0, 0, 0, 0, 0, 0, 0)"},
		{"RawSyscall", "syscall.RawSyscall(0, 0, 0, 0)"},
		{"RawSyscall6", "syscall.RawSyscall6(0, 0, 0, 0, 0, 0, 0)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := []byte(`package bad
import "syscall"
func f() { ` + tc.call + ` }`)
			if got := checkSyscallPolicy("local/planted.go", source); len(got) != 1 {
				t.Fatalf("raw syscall violations: %v", got)
			}
		})
	}
}

func TestFilepathGlobDotImportIsRejectedInRestrictedTree(t *testing.T) {
	source := []byte(`package discover
import . "path/filepath"
func f() { _, _ = Glob("*.conf") }`)
	if got := checkGlobPolicy("discover/planted.go", source); len(got) != 1 {
		t.Fatalf("filepath dot-import glob violations: %v", got)
	}
}
