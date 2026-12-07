// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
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

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	_ "github.com/WEBDEPLOY-Srl/pqcmap/checks"
	"github.com/WEBDEPLOY-Srl/pqcmap/docs"
	dnsprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dns"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

var version = "0.2.0"
var commit = "development"

type command struct {
	summary string
	run     func(string, []string, io.Writer, io.Writer) int
	usage   func(string, io.Writer)
}

var commands = map[CommandName]command{}

func register(name CommandName, summary string, fn func(string, []string, io.Writer, io.Writer) int, usage func(string, io.Writer)) {
	if _, exists := commands[name]; exists {
		panic("duplicate command: " + name)
	}
	commands[name] = command{summary: summary, run: fn, usage: usage}
}
func init() {
	register(CommandScan, "grade explicitly named TLS and SSH targets", scan, scanUsage)
	register(CommandCatalog, "list tools and checks", catalogCmd, catalogUsage)
	register(CommandExplain, "show check or reason details", explain, explainUsage)
	register(CommandVersion, "print version information", versionCmd, versionUsage)
	register(CommandHelp, "show command help", helpCommand, printUsage)
}

// Main runs pqcmap commands under prog and returns the command exit code.
func Main(prog string, args []string, stdout, stderr io.Writer) int {
	return runWithProgram(prog, args, stdout, stderr)
}

func run(args []string, stdout, stderr io.Writer) int {
	return Main(string(ProgramPQCMap), args, stdout, stderr)
}

func runWithProgram(prog string, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usage(prog, stderr)
	}
	if args[0] == string(FlagHelpLong) || args[0] == string(FlagHelpShort) {
		printUsage(prog, stdout)
		return 0
	}
	if args[0] == string(CommandHelp) {
		return helpCommand(prog, args[1:], stdout, stderr)
	}
	name, err := ParseCommandName(args[0])
	if err != nil {
		fmt.Fprintln(stderr, err)
		printUsage(prog, stderr)
		return 2
	}
	c := commands[name]
	return c.run(prog, args[1:], stdout, stderr)
}
func usage(prog string, w io.Writer) int { printUsage(prog, w); return 2 }
func printUsage(prog string, w io.Writer) {
	fmt.Fprintf(w, "usage: %s <command> [flags]\n", prog)
	names := make([]CommandName, 0, len(commands))
	for name := range commands {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool { return names[i] < names[j] })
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
	name, err := ParseCommandName(args[0])
	if err == nil {
		c := commands[name]
		c.usage(prog, stdout)
		return 0
	}
	fmt.Fprintln(stderr, err)
	printUsage(prog, stderr)
	return 2
}

func flagSet(name, usage string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), usage)
		fs.PrintDefaults()
	}
	return fs
}

func parseFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer) error {
	var output bytes.Buffer
	fs.SetOutput(&output)
	err := fs.Parse(args)
	if err != nil {
		destination := stderr
		if errors.Is(err, flag.ErrHelp) {
			destination = stdout
		}
		_, _ = io.Copy(destination, &output)
	}
	return err
}

type scanFlagOptions struct {
	profile, format, out, sni, targets, resolver *string
	timeout, interval                            *time.Duration
	concurrency, maxTargets                      *int
	failOn                                       *string
}

func newScanFlagSet(prog string) (*flag.FlagSet, scanFlagOptions) {
	fs := flagSet(string(CommandScan), fmt.Sprintf("usage: %s %s [flags] TARGET... | --targets FILE", prog, CommandScan))
	options := scanFlagOptions{
		profile:     fs.String(string(FlagProfile), string(catalog.Pragmatic), fmt.Sprintf("grading profile: %s or %s", catalog.Pragmatic, catalog.CNSA)),
		format:      fs.String(string(FlagFormat), string(FormatAuto), "output format: "+formatHelp(report.Formats())),
		out:         fs.String(string(FlagOut), "", "write report to file"),
		sni:         fs.String(string(FlagSNI), "", "TLS SNI name"),
		targets:     fs.String(string(FlagTargets), "", "read targets from FILE (- for stdin)"),
		resolver:    fs.String(string(FlagResolver), "", "numeric DNS resolver IP[:port] (default: first nameserver in /etc/resolv.conf)"),
		timeout:     fs.Duration(string(FlagTimeout), 10*time.Second, "timeout per handshake"),
		interval:    fs.Duration(string(FlagMinInterval), 250*time.Millisecond, "minimum delay between connections to a host"),
		concurrency: fs.Int(string(FlagConcurrency), 4, "maximum concurrent targets"),
		maxTargets:  fs.Int(string(FlagMaxTargets), 256, "maximum targets"),
		failOn:      fs.String(string(FlagFailOn), string(catalog.Fail), fmt.Sprintf("exit 1 on %s or %s", catalog.Fail, catalog.Warn)),
	}
	return fs, options
}

func newCatalogFlagSet(prog string) (*flag.FlagSet, *bool) {
	fs := flagSet(string(CommandCatalog), fmt.Sprintf("usage: %s %s [flags]", prog, CommandCatalog))
	jsonOutput := fs.Bool(string(FlagJSON), false, "export catalog JSON")
	return fs, jsonOutput
}

func newVersionFlagSet(prog string) (*flag.FlagSet, *bool) {
	fs := flagSet(string(CommandVersion), fmt.Sprintf("usage: %s %s [flags]", prog, CommandVersion))
	jsonOutput := fs.Bool(string(FlagJSON), false, "print version as JSON")
	return fs, jsonOutput
}

func explainUsage(prog string, w io.Writer) {
	fmt.Fprintf(w, "usage: %s explain CHECK-ID|REASON\n", prog)
}

func scanUsage(prog string, w io.Writer) {
	fs, _ := newScanFlagSet(prog)
	fs.SetOutput(w)
	fs.Usage()
}

func catalogUsage(prog string, w io.Writer) {
	fs, _ := newCatalogFlagSet(prog)
	fs.SetOutput(w)
	fs.Usage()
}

func versionUsage(prog string, w io.Writer) {
	fs, _ := newVersionFlagSet(prog)
	fs.SetOutput(w)
	fs.Usage()
}

type catalogExport struct {
	CatalogVersion     string                      `json:"catalogVersion"`
	Tools              []catalog.Tool              `json:"tools"`
	Coverage           []catalog.Coverage          `json:"coverage"`
	CoverageSources    []catalog.CoverageSource    `json:"coverageSources"`
	SupportedProtocols []catalog.SupportedProtocol `json:"supportedProtocols"`
	SocketIdentified   []report.SocketIdentified   `json:"socketIdentified"`
	NameSources        []report.NameSource         `json:"nameSources"`
	SoftwareSources    []report.SoftwareSource     `json:"softwareSources"`
}

func scan(prog string, args []string, out, errOut io.Writer) int {
	return scanWithScanners(prog, args, out, errOut, scanners)
}

func scanWithScanners(prog string, args []string, out, errOut io.Writer, registry map[catalog.Scheme]scannerEntry) int {
	fs, options := newScanFlagSet(prog)
	if e := parseFlags(fs, args, out, errOut); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	profile, profileErr := catalog.ParseProfile(*options.profile)
	format, formatErr := ParseOutputFormat(*options.format)
	failOn, failOnErr := catalog.ParseOutcome(*options.failOn)
	var resolverErr error
	if *options.resolver != "" {
		_, resolverErr = dnsprobe.ParseResolverAddress(*options.resolver)
	}
	if (fs.NArg() == 0 && *options.targets == "") || (fs.NArg() > 0 && *options.targets != "") || profileErr != nil || formatErr != nil || (format != FormatAuto && format != FormatText && format != FormatJSON && format != FormatMarkdown && format != FormatPrometheus && format != FormatCBOM) || failOnErr != nil || (failOn != catalog.Fail && failOn != catalog.Warn) || *options.timeout <= 0 || *options.interval < 0 || *options.concurrency < 1 || *options.maxTargets < 1 || resolverErr != nil {
		fmt.Fprintln(errOut, "invalid scan options or missing target")
		return 2
	}
	var ts []targetArg
	if *options.targets != "" {
		parsed, e := loadTargetsFileWithSNI(*options.targets, *options.maxTargets, *options.sni)
		if e != nil {
			fmt.Fprintln(errOut, e)
			return 2
		}
		ts = parsed
	} else {
		for _, raw := range fs.Args() {
			t, e := parseTarget(raw, *options.sni)
			if e != nil {
				fmt.Fprintln(errOut, e)
				return 2
			}
			ts = append(ts, t)
		}
	}
	scanOpts := scanOptions{profile: profile, timeout: *options.timeout, interval: *options.interval, concurrency: *options.concurrency, MaxTargets: *options.maxTargets, resolver: *options.resolver}
	if e := targetLimitError(len(ts), scanOpts.MaxTargets); e != nil {
		fmt.Fprintln(errOut, e)
		return 2
	}
	for _, target := range ts {
		if target.scheme == catalog.SchemeDNSSEC || target.scheme == catalog.SchemeDKIM {
			var selection dnsResolverSelection
			scanOpts, selection = configureDNSClients(scanOpts, nil, nil)
			printNotices(prog, selection.notices, errOut)
			break
		}
	}
	fmtOut := format
	if fmtOut == FormatAuto {
		if f, ok := out.(*os.File); ok {
			if st, e := f.Stat(); e == nil && st.Mode()&os.ModeCharDevice != 0 {
				fmtOut = FormatText
			}
		}
		if fmtOut == FormatAuto {
			fmtOut = FormatJSON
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
	r := report.New(profile, version, commit)
	r.Unchecked = append(r.Unchecked, scanOpts.dnsResolverUnchecked...)
	targets, runErr := runTargetsWithScanners(context.Background(), ts, scanOpts, registry)
	if runErr != nil {
		if reportFile != nil {
			_ = reportFile.Close()
		}
		fmt.Fprintln(errOut, runErr)
		return 2
	}
	r.Targets = targets
	r.Recount()
	var e error
	switch fmtOut {
	case FormatJSON:
		e = r.JSON(out)
	case FormatMarkdown:
		e = r.Markdown(out)
	case FormatPrometheus:
		e = r.Prom(out)
	case FormatCBOM:
		e = r.CBOM(out)
	default:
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
	return scanExitCode(r, failOn)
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
		e := enc.Encode(catalogExport{
			CatalogVersion: catalog.CatalogVersion,
			Tools:          catalog.Default.Tools, Coverage: catalog.OpenGaps(),
			CoverageSources: catalog.CoverageSources, SupportedProtocols: catalog.SupportedProtocols(),
			SocketIdentified: report.SocketIdentifiedValues, NameSources: report.NameSourceValues,
			SoftwareSources: report.SoftwareSourceValues,
		})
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
	if len(args) == 1 && (args[0] == string(FlagHelpShort) || args[0] == string(FlagHelpLong)) {
		explainUsage(prog, out)
		return 0
	}
	if len(args) != 1 {
		explainUsage(prog, errOut)
		return 2
	}
	name := args[0]
	checkID, checkErr := catalog.ParseCheckID(name)
	var check catalog.Check
	if checkErr == nil {
		check, _ = catalog.CheckByID(checkID)
	} else {
		reason, err := catalog.ParseReason(name)
		if err == nil {
			check, _, _ = catalog.ReasonByCode(reason)
		} else {
			fmt.Fprintf(errOut, "unknown check or reason %q\n", name)
			return 2
		}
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
		return mapEncode(out, map[string]string{"name": string(report.ScannerPQCMap), "version": version, "commit": commit, "catalogVersion": catalog.CatalogVersion})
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
