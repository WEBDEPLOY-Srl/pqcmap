// SPDX-License-Identifier: Apache-2.0

package tools

import (
	"bufio"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFuzzTargetListMatchesTree(t *testing.T) {
	root := filepath.Clean("..")
	listed := map[string]bool{}
	file, err := os.Open("fuzz-targets.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) != 2 {
			t.Fatalf("invalid fuzz target row %q; want package and function", scanner.Text())
		}
		key := fields[0] + " " + fields[1]
		if listed[key] {
			t.Errorf("duplicate fuzz target %q", key)
		}
		listed[key] = true
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
	found, err := fuzzFunctions(root)
	if err != nil {
		t.Fatal(err)
	}
	assertFuzzTargetSetsEqual(t, found, listed)
	for key := range listed {
		fields := strings.Fields(key)
		corpus := filepath.Join(root, filepath.FromSlash(fields[0]), "testdata", "fuzz", fields[1])
		entries, err := os.ReadDir(corpus)
		if err != nil || len(entries) == 0 {
			t.Errorf("fuzz target %q has no seed corpus in %s", key, corpus)
		}
	}
}

func TestFuzzTargetDiscoveryRequiresTestFileAndTestingF(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"fuzz_test.go":  "package app\nimport \"testing\"\nfunc FuzzRoot(f *testing.F) {}\n",
		"parser.go":     "package app\nimport \"testing\"\nfunc FuzzProduction(f *testing.F) {}\n",
		"wrong_test.go": "package app\nimport \"testing\"\nfunc FuzzWrongArg(f *testing.T) {}\n",
		"production.go": "package app\nimport \"testing\"\nfunc FuzzNotTest(f *testing.F) {}\n",
	}
	for name, source := range files {
		if err := os.WriteFile(filepath.Join(root, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	found, err := fuzzFunctions(root)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"./. FuzzRoot": true}
	assertFuzzTargetSetsEqual(t, found, want)
}

func TestFuzzTargetDiscoverySkipsTestdataAndVendor(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		"app/parser_test.go":         "package app\nfunc FuzzParser(f *testing.F) {}\n",
		"app/testdata/corpus.go":     "package app\nfunc FuzzCorpus(f *testing.F) {}\n",
		"app/vendor/dependency.go":   "package app\nfunc FuzzVendor(f *testing.F) {}\n",
		"testdata/generated/test.go": "package generated\nfunc FuzzGenerated(f *testing.F) {}\n",
		"vendor/example/test.go":     "package example\nfunc FuzzVendored(f *testing.F) {}\n",
	}
	for name, source := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	found, err := fuzzFunctions(root)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{"./app FuzzParser": true}
	assertFuzzTargetSetsEqual(t, found, want)
}

func fuzzFunctions(root string) (map[string]bool, error) {
	found := map[string]bool{}
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if entry.IsDir() {
			switch entry.Name() {
			case ".git", "testdata", "vendor":
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(path) != ".go" || !strings.HasSuffix(path, "_test.go") {
			return nil
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			return err
		}
		relDir, err := filepath.Rel(root, filepath.Dir(path))
		if err != nil {
			return err
		}
		pkg := "./" + filepath.ToSlash(relDir)
		if relDir == "." {
			pkg = "./."
		}
		for _, decl := range parsed.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Fuzz") || !validFuzzSignature(fn) {
				continue
			}
			found[pkg+" "+fn.Name.Name] = true
		}
		return nil
	})
	return found, err
}

func validFuzzSignature(fn *ast.FuncDecl) bool {
	if fn.Type.Params == nil || len(fn.Type.Params.List) != 1 || len(fn.Type.Params.List[0].Names) != 1 {
		return false
	}
	star, ok := fn.Type.Params.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	selector, ok := star.X.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "F" {
		return false
	}
	packageName, ok := selector.X.(*ast.Ident)
	return ok && packageName.Name == "testing"
}

func assertFuzzTargetSetsEqual(t *testing.T, found, listed map[string]bool) {
	t.Helper()
	for key := range found {
		if !listed[key] {
			t.Errorf("fuzz target missing from tools/fuzz-targets.txt: %s", key)
		}
	}
	for key := range listed {
		if !found[key] {
			t.Errorf("listed fuzz target not found in tree: %s", key)
		}
	}
}
