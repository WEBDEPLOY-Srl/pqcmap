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
	"strconv"
	"strings"
	"testing"
)

var privateIPv4 = regexp.MustCompile(`(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3})`)
var privateIPv6 = regexp.MustCompile(`(?i)\bfd[0-9a-f]{2}(?::[0-9a-f]{0,4}){1,7}\b`)
var domainToken = regexp.MustCompile(`\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:it|org|com|net|io|eu|dev|app|cloud)\b`)

type violation struct {
	path    string
	rule    string
	visited bool
}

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
	if visitedCount < 51 {
		t.Fatalf("source policy visited %d files; want at least 51", visitedCount)
	}
	t.Logf("source policy visited %d files", visitedCount)
	for _, name := range []string{"go.mod", "README.md", "probe/tlsprobe/tlsprobe.go"} {
		if !visited[name] {
			t.Fatalf("source policy did not visit %s", name)
		}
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
		if entry.IsDir() {
			if path != root && strings.HasPrefix(entry.Name(), ".") && entry.Name() != ".woodpecker" {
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
		if privateIPv4.Match(data) || privateIPv6.Match(data) {
			add(rel, "private-address")
		}
		for _, match := range domainToken.FindAllString(content, -1) {
			if !publicDomainAllowed(match) {
				add(rel, "unapproved-domain")
			}
		}
		if strings.HasSuffix(rel, ".go") {
			if !strings.HasSuffix(rel, "_test.go") {
				for _, rule := range checkExecPolicy(rel, data) {
					add(rel, rule)
				}
				for _, rule := range checkOpenPolicy(rel, data) {
					add(rel, rule)
				}
				for _, rule := range checkSyscallPolicy(rel, data) {
					add(rel, rule)
				}
			}
			if !strings.HasPrefix(content, "// SPDX-License-Identifier: Apache-2.0") {
				add(rel, "missing-spdx")
			}
			if strings.Contains(content, "Insecure"+"SkipVerify") && rel != allowedTLS {
				add(rel, "tls-verification-bypass")
			}
			if strings.Contains(content, "net/"+"http") {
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

// discover/privilege.go reads process metadata from /proc; the socket file reads
// are also limited to /proc. Report output uses mode 0600 and is not an input.
var allowedFileOpenPaths = map[string]bool{
	"discover/sockets_linux.go": true,
	"discover/privilege.go":     true,
	"cli/reportfile.go":         true,
	// Operator-named input files (targets list, stored report, nmap XML): final-component O_NOFOLLOW, fstat regular, size cap; not discovered data.
	"cli/input.go": true,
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

func publicDomainAllowed(domain string) bool {
	for _, allowed := range []string{"example.org", "example.com", "example.net", "invalid", "github.com", "json-schema.org", "openssh.com", "libssh.org", "apache.org", "datatracker.ietf.org", "golang.org", "rfc-editor.org"} {
		if domain == allowed || strings.HasSuffix(domain, "."+allowed) {
			return true
		}
	}
	return domain == "git.webdeploy.it"
}

func TestPublicDomainAllowlist(t *testing.T) {
	for _, domain := range []string{"example.org", "api.example.com", "host.invalid", "github.com", "json-schema.org", "openssh.com", "libssh.org", "www.apache.org", "datatracker.ietf.org", "golang.org", "rfc-editor.org", "git.webdeploy.it"} {
		if !publicDomainAllowed(domain) {
			t.Errorf("approved domain rejected: %s", domain)
		}
	}
	for _, domain := range []string{"service.example." + "dev", "host.private.test"} {
		if publicDomainAllowed(domain) {
			t.Errorf("unapproved domain accepted: %s", domain)
		}
	}
}

func TestScanTreeReportsPolicyViolations(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"domain.txt": "service.example." + "dev",
		"shared.txt": "100." + "64.1.2",
		"ula.txt":    "fd" + "00::1",
		"no-spdx.go": "package bad\n",
		"command.go": "// SPDX-License-Identifier: Apache-2.0\npackage bad\nimport " + "\"os/" + "exec\"",
	}
	for name, contents := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := map[string]bool{
		"domain.txt:unapproved-domain":         false,
		"shared.txt:private-address":           false,
		"ula.txt:private-address":              false,
		"no-spdx.go:missing-spdx":              false,
		"command.go:exec-import-outside-local": false,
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
			if key != "sha256" && longBase64.MatchString(value) {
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
