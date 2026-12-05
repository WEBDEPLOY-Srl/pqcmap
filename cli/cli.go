// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	_ "github.com/WEBDEPLOY-Srl/pqgrade/checks"
	"github.com/WEBDEPLOY-Srl/pqgrade/docs"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

var version = "0.1.1"
var commit = "development"

type command struct {
	summary string
	run     func(string, []string, io.Writer, io.Writer) int
}

var commands = map[string]command{}

func register(name, summary string, fn func(string, []string, io.Writer, io.Writer) int) {
	if _, exists := commands[name]; exists {
		panic("duplicate command: " + name)
	}
	commands[name] = command{summary: summary, run: fn}
}
func init() {
	register("scan", "grade explicitly named TLS and SSH targets", scan)
	register("catalog", "list tools and checks", catalogCmd)
	register("explain", "show check or reason details", explain)
	register("version", "print version information", versionCmd)
	register("help", "show command help", helpCommand)
}

// Main runs pqgrade commands under prog and returns the command exit code.
func Main(prog string, args []string, stdout, stderr io.Writer) int {
	return runWithProgram(prog, args, stdout, stderr)
}

func run(args []string, stdout, stderr io.Writer) int {
	return Main("pqgrade", args, stdout, stderr)
}

func runWithProgram(prog string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usage(prog, stderr)
	}
	if args[0] == "--help" || args[0] == "-h" {
		printUsage(prog, stdout)
		return 0
	}
	if args[0] == "help" {
		return helpCommand(prog, args[1:], stdout, stderr)
	}
	c, ok := commands[args[0]]
	if !ok {
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		printUsage(prog, stderr)
		return 2
	}
	return c.run(prog, args[1:], stdout, stderr)
}
func usage(prog string, w io.Writer) int { printUsage(prog, w); return 2 }
func printUsage(prog string, w io.Writer) {
	fmt.Fprintf(w, "usage: %s <scan|catalog|explain|version> [flags]\n", prog)
	names := make([]string, 0, len(commands))
	for name := range commands {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(w, "  %-8s %s\n", name, commands[name].summary)
	}
}
func helpCommand(prog string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(prog, stdout)
		return 0
	}
	if len(args) != 1 {
		printUsage(prog, stderr)
		return 2
	}
	if commandUsage(prog, args[0], stdout) {
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n", args[0])
	printUsage(prog, stderr)
	return 2
}
func commandUsage(prog, name string, out io.Writer) bool {
	switch name {
	case "scan":
		fs, _ := newScanFlagSet(prog)
		fs.SetOutput(out)
		fs.Usage()
	case "catalog":
		fs, _ := newCatalogFlagSet(prog)
		fs.SetOutput(out)
		fs.Usage()
	case "version":
		fs, _ := newVersionFlagSet(prog)
		fs.SetOutput(out)
		fs.Usage()
	case "explain":
		explainUsage(prog, out)
	default:
		return false
	}
	return true
}

func flagSet(name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), usage)
		fs.PrintDefaults()
	}
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string, _ io.Writer, stderr io.Writer) error {
	fs.SetOutput(stderr)
	return fs.Parse(args)
}

type scanFlagOptions struct {
	profile, format, out, sni *string
	timeout, interval         *time.Duration
	concurrency, maxTargets   *int
	failOn                    *string
}

func newScanFlagSet(prog string) (*flag.FlagSet, scanFlagOptions) {
	fs := flagSet("scan", fmt.Sprintf("usage: %s scan [flags] TARGET...", prog))
	options := scanFlagOptions{
		profile:     fs.String("profile", "pragmatic", "grading profile: pragmatic or cnsa"),
		format:      fs.String("format", "", "output format: text or json"),
		out:         fs.String("out", "", "write report to file"),
		sni:         fs.String("sni", "", "TLS SNI name"),
		timeout:     fs.Duration("timeout", 10*time.Second, "timeout per handshake"),
		interval:    fs.Duration("min-interval", 250*time.Millisecond, "minimum delay between connections to a host"),
		concurrency: fs.Int("concurrency", 4, "maximum concurrent targets"),
		maxTargets:  fs.Int("max-targets", 256, "maximum targets"),
		failOn:      fs.String("fail-on", "fail", "exit 1 on fail or warn"),
	}
	return fs, options
}

func newCatalogFlagSet(prog string) (*flag.FlagSet, *bool) {
	fs := flagSet("catalog", fmt.Sprintf("usage: %s catalog [flags]", prog))
	jsonOutput := fs.Bool("json", false, "export catalog JSON")
	return fs, jsonOutput
}

func newVersionFlagSet(prog string) (*flag.FlagSet, *bool) {
	fs := flagSet("version", fmt.Sprintf("usage: %s version [flags]", prog))
	jsonOutput := fs.Bool("json", false, "print version as JSON")
	return fs, jsonOutput
}

func explainUsage(prog string, w io.Writer) {
	fmt.Fprintf(w, "usage: %s explain CHECK-ID|REASON\n", prog)
}

func scan(prog string, args []string, out, errOut io.Writer) int {
	fs, options := newScanFlagSet(prog)
	if e := parseFlags(fs, args, out, errOut); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 || (*options.profile != "pragmatic" && *options.profile != "cnsa") || (*options.format != "" && *options.format != "text" && *options.format != "json") || (*options.failOn != "fail" && *options.failOn != "warn") || *options.timeout <= 0 || *options.interval < 0 || *options.concurrency < 1 || *options.maxTargets < 1 {
		fmt.Fprintln(errOut, "invalid scan options or missing target")
		return 2
	}
	var ts []targetArg
	for _, raw := range fs.Args() {
		t, e := parseTarget(raw, *options.sni)
		if e != nil {
			fmt.Fprintln(errOut, e)
			return 2
		}
		ts = append(ts, t)
	}
	scanOpts := scanOptions{profile: *options.profile, timeout: *options.timeout, interval: *options.interval, concurrency: *options.concurrency, MaxTargets: *options.maxTargets}
	if e := targetLimitError(len(ts), scanOpts.MaxTargets); e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	fmtOut := *options.format
	if fmtOut == "" {
		if f, ok := out.(*os.File); ok {
			if st, e := f.Stat(); e == nil && st.Mode()&os.ModeCharDevice != 0 {
				fmtOut = "text"
			}
		}
		if fmtOut == "" {
			fmtOut = "json"
		}
	}
	var reportFile *os.File
	if *options.out != "" {
		f, e := openReportFile(*options.out)
		if e != nil {
			fmt.Fprintf(errOut, "create report: %v\n", e)
			return 4
		}
		reportFile = f
		out = f
	}
	r := report.New(catalog.Profile(*options.profile), version, commit)
	targets := runTargets(context.Background(), ts, scanOpts)
	r.Targets = targets
	r.Recount()
	var e error
	if fmtOut == "json" {
		e = r.JSON(out)
	} else {
		e = r.Text(out)
	}
	if reportFile != nil {
		if closeErr := reportFile.Close(); e == nil {
			e = closeErr
		}
	}
	if e != nil {
		fmt.Fprintf(errOut, "write report: %v\n", e)
		return 4
	}
	return scanExitCode(r, *options.failOn)
}
func openReportFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(0o600); err != nil {
		closeErr := f.Close()
		if closeErr != nil {
			return nil, fmt.Errorf("chmod report: %w; close report: %v", err, closeErr)
		}
		return nil, err
	}
	return f, nil
}

func catalogCmd(prog string, args []string, out, errOut io.Writer) int {
	fs, jsonOutput := newCatalogFlagSet(prog)
	if e := parseFlags(fs, args, out, errOut); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		return 2
	}
	if *jsonOutput {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		e := enc.Encode(catalog.Default)
		if e != nil {
			fmt.Fprintln(errOut, e)
			return 4
		}
		return 0
	}
	for _, t := range catalog.Default.Tools {
		fmt.Fprintf(out, "%s (%s)\n", t.ID, t.Name)
		for _, c := range t.Checks {
			fmt.Fprintf(out, "  %-22s %s\n", c.ID, c.Title)
		}
	}
	return 0
}
func explain(prog string, args []string, out, errOut io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		explainUsage(prog, out)
		return 0
	}
	if len(args) != 1 {
		explainUsage(prog, errOut)
		return 2
	}
	name := args[0]
	check, ok := catalog.CheckByID(name)
	if !ok {
		check, _, ok = catalog.ReasonByCode(name)
	}
	if !ok {
		fmt.Fprintf(errOut, "unknown check or reason %q\n", name)
		return 2
	}
	data, e := docs.Checks.ReadFile("checks/" + string(check.ID) + ".md")
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 4
	}
	text := string(data)
	if name != string(check.ID) {
		heading := "### " + name + "\n"
		idx := strings.Index(text, "\n"+heading)
		start := 0
		if idx >= 0 {
			start = idx + 1
		} else if !strings.HasPrefix(text, heading) {
			fmt.Fprintf(errOut, "reason section missing: %s\n", name)
			return 4
		}
		end := len(text)
		for _, marker := range []string{"\n### ", "\n## "} {
			if next := strings.Index(text[start+len(heading):], marker); next >= 0 && start+len(heading)+next < end {
				end = start + len(heading) + next
			}
		}
		text = text[start:end]
	}
	_, e = io.WriteString(out, text)
	if e == nil && !strings.HasSuffix(text, "\n") {
		_, e = io.WriteString(out, "\n")
	}
	if e != nil {
		fmt.Fprintln(errOut, e)
		return 4
	}
	return 0
}
func versionCmd(prog string, args []string, out, errOut io.Writer) int {
	fs, jsonOutput := newVersionFlagSet(prog)
	if e := parseFlags(fs, args, out, errOut); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() != 0 {
		return 2
	}
	if *jsonOutput {
		return mapEncode(out, map[string]string{"name": "pqgrade", "version": version, "commit": commit, "catalogVersion": catalog.CatalogVersion})
	}
	fmt.Fprintf(out, "%s %s (%s)\n", prog, version, commit)
	return 0
}
func mapEncode(w io.Writer, v any) int {
	if e := json.NewEncoder(w).Encode(v); e != nil {
		return 4
	}
	return 0
}
