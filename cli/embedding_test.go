// SPDX-License-Identifier: Apache-2.0
package cli_test

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/cli"
)

type GoImportPath string

const GoFlagImportPath GoImportPath = "flag"

func TestMainUsesEmbeddingProgramInHelp(t *testing.T) {
	var out, errOut bytes.Buffer
	if code := cli.Main("inwd pqgrade", []string{string(cli.CommandHelp)}, &out, &errOut); code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "usage: inwd pqgrade") {
		t.Fatalf("help lacks embedding program: %q", out.String())
	}
	out.Reset()
	if code := cli.Main("inwd pqgrade", []string{string(cli.CommandHelp), string(cli.CommandScan)}, &out, &errOut); code != 0 {
		t.Fatalf("scan help exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "usage: inwd pqgrade scan") {
		t.Fatalf("subcommand help lacks embedding program: %q", out.String())
	}
}

func TestSequentialMainCallsDoNotShareFlags(t *testing.T) {
	var jsonOut, textOut, errOut bytes.Buffer
	if code := cli.Main(string(cli.ProgramPQGrade), []string{string(cli.CommandVersion), "--" + string(cli.FlagJSON)}, &jsonOut, &errOut); code != 0 {
		t.Fatalf("JSON version exit=%d stderr=%q", code, errOut.String())
	}
	if code := cli.Main(string(cli.ProgramPQGrade), []string{string(cli.CommandVersion)}, &textOut, &errOut); code != 0 {
		t.Fatalf("text version exit=%d stderr=%q", code, errOut.String())
	}
	if !strings.HasPrefix(jsonOut.String(), "{") || !strings.HasPrefix(textOut.String(), "pqgrade ") {
		t.Fatalf("flag state leaked: JSON=%q text=%q", jsonOut.String(), textOut.String())
	}
}

func TestCLISourceAvoidsProcessAndGlobalFlagState(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Dir(file)
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	visited := 0
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		visited++
		path := filepath.Join(root, entry.Name())
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		imports := map[string]string{}
		for _, imp := range f.Imports {
			name := filepath.Base(strings.Trim(imp.Path.Value, `"`))
			if imp.Name != nil {
				name = imp.Name.Name
			}
			imports[name] = strings.Trim(imp.Path.Value, `"`)
		}
		ast.Inspect(f, func(node ast.Node) bool {
			sel, ok := node.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			base, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			switch {
			case imports[base.Name] == "os" && (sel.Sel.Name == "Exit" || sel.Sel.Name == "Args" || sel.Sel.Name == "Stdout" || sel.Sel.Name == "Stderr"):
				t.Errorf("%s references os.%s", entry.Name(), sel.Sel.Name)
			case imports[base.Name] == string(GoFlagImportPath) && sel.Sel.Name == "CommandLine":
				t.Errorf("%s references flag.CommandLine", entry.Name())
			}
			return true
		})
	}
	if visited == 0 {
		t.Fatal("checked zero cli source files")
	}
}
