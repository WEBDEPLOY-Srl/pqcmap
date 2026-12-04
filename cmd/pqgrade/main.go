// SPDX-License-Identifier: Apache-2.0
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	_ "github.com/WEBDEPLOY-Srl/pqgrade/checks"
	"github.com/WEBDEPLOY-Srl/pqgrade/docs"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/tlsprobe"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

var version = "0.1.1"
var commit = "development"

type targetArg struct{ raw, scheme, host, address, sni string }
type hostGate struct {
	mu   sync.Mutex
	last time.Time
}

func (g *hostGate) run(interval time.Duration, fn func() report.Target) report.Target {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.last.IsZero() {
		if wait := time.Until(g.last.Add(interval)); wait > 0 {
			time.Sleep(wait)
		}
	}
	out := fn()
	g.last = time.Now()
	return out
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		return usage(stderr)
	}
	switch args[0] {
	case "--help", "-h":
		printUsage(stdout)
		return 0
	case "help":
		return helpCommand(args[1:], stdout, stderr)
	case "scan":
		return scan(args[1:], stdout, stderr)
	case "catalog":
		return catalogCmd(args[1:], stdout, stderr)
	case "explain":
		return explain(args[1:], stdout, stderr)
	case "version":
		return versionCmd(args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n", args[0])
		printUsage(stderr)
		return 2
	}
}
func usage(w io.Writer) int {
	printUsage(w)
	return 2
}
func printUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: pqgrade <scan|catalog|explain|version> [flags]")
}

func helpCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	if len(args) != 1 {
		printUsage(stderr)
		return 2
	}
	if commandUsage(args[0], stdout) {
		return 0
	}
	fmt.Fprintf(stderr, "unknown command %q\n", args[0])
	printUsage(stderr)
	return 2
}

func commandUsage(command string, out io.Writer) bool {
	switch command {
	case "scan":
		fs, _ := newScanFlagSet()
		fs.SetOutput(out)
		fs.Usage()
	case "catalog":
		fs, _ := newCatalogFlagSet()
		fs.SetOutput(out)
		fs.Usage()
	case "version":
		fs, _ := newVersionFlagSet()
		fs.SetOutput(out)
		fs.Usage()
	case "explain":
		explainUsage(out)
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
	profile, format, out, sni *string
	timeout, interval         *time.Duration
	concurrency               *int
	failOn                    *string
}

func newScanFlagSet() (*flag.FlagSet, scanFlagOptions) {
	fs := flagSet("scan", "usage: pqgrade scan [flags] TARGET...")
	options := scanFlagOptions{
		profile:     fs.String("profile", "pragmatic", "grading profile: pragmatic or cnsa"),
		format:      fs.String("format", "", "output format: text or json"),
		out:         fs.String("out", "", "write report to file"),
		sni:         fs.String("sni", "", "TLS SNI name"),
		timeout:     fs.Duration("timeout", 10*time.Second, "timeout per handshake"),
		interval:    fs.Duration("min-interval", 250*time.Millisecond, "minimum delay between connections to a host"),
		concurrency: fs.Int("concurrency", 4, "maximum concurrent targets"),
		failOn:      fs.String("fail-on", "fail", "exit 1 on fail or warn"),
	}
	return fs, options
}

func newCatalogFlagSet() (*flag.FlagSet, *bool) {
	fs := flagSet("catalog", "usage: pqgrade catalog [flags]")
	jsonOutput := fs.Bool("json", false, "export catalog JSON")
	return fs, jsonOutput
}

func newVersionFlagSet() (*flag.FlagSet, *bool) {
	fs := flagSet("version", "usage: pqgrade version [flags]")
	jsonOutput := fs.Bool("json", false, "print version as JSON")
	return fs, jsonOutput
}

func explainUsage(w io.Writer) {
	fmt.Fprintln(w, "usage: pqgrade explain CHECK-ID|REASON")
}

func scan(args []string, out, errOut io.Writer) int {
	fs, options := newScanFlagSet()
	if e := parseFlags(fs, args, out, errOut); e != nil {
		if errors.Is(e, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if fs.NArg() == 0 || (*options.profile != "pragmatic" && *options.profile != "cnsa") || (*options.format != "" && *options.format != "text" && *options.format != "json") || (*options.failOn != "fail" && *options.failOn != "warn") || *options.timeout <= 0 || *options.interval < 0 || *options.concurrency < 1 {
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
	sem := make(chan struct{}, *options.concurrency)
	var wg sync.WaitGroup
	var mu sync.Mutex
	gates := map[string]*hostGate{}
	targets := make([]report.Target, len(ts))
	for i, t := range ts {
		i, t := i, t
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			mu.Lock()
			g := gates[t.host]
			if g == nil {
				g = &hostGate{}
				gates[t.host] = g
			}
			mu.Unlock()
			targets[i] = g.run(*options.interval, func() report.Target {
				return safeTargetScan(t, func() report.Target {
					return scanTarget(context.Background(), t, catalog.Profile(*options.profile), *options.timeout, *options.interval)
				})
			})
		}()
	}
	wg.Wait()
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

func safeTargetScan(target targetArg, scan func() report.Target) (result report.Target) {
	defer func() {
		if recover() != nil {
			result = report.Target{
				ID: target.raw, Tool: catalog.ToolID(target.scheme), Address: target.address, Name: target.host,
				Verdict: catalog.Error, Findings: []report.Finding{}, Observations: report.Observations{},
				Errors: []report.Error{{Stage: "internal", Code: "protocol", Message: "target probe panicked"}},
			}
		}
	}()
	return scan()
}
func scanExitCode(r report.Report, failOn string) int {
	failed, hasError := false, false
	for _, t := range r.Targets {
		if len(t.Errors) > 0 {
			hasError = true
			for _, targetErr := range t.Errors {
				if targetErr.Stage == "internal" {
					return 4
				}
			}
		}
		for _, f := range t.Findings {
			if f.Outcome == catalog.Error {
				hasError = true
			}
			if failOn == "warn" && (f.Outcome == catalog.Warn || f.Outcome == catalog.Fail) {
				failed = true
			}
			if failOn == "fail" && f.Outcome == catalog.Fail {
				failed = true
			}
		}
	}
	if failed {
		return 1
	}
	if hasError {
		return 3
	}
	return 0
}
func parseTarget(raw, sni string) (targetArg, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" || (u.Scheme != "tls" && u.Scheme != "ssh") || u.User != nil || u.Path != "" {
		return targetArg{}, fmt.Errorf("invalid target %q; expected tls://host[:443] or ssh://host[:22]", raw)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		if u.Scheme == "tls" {
			port = "443"
		} else {
			port = "22"
		}
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return targetArg{}, fmt.Errorf("invalid target %q; port must be in 1..65535", raw)
	}
	port = strconv.Itoa(portNumber)
	addr := net.JoinHostPort(host, port)
	sn := sni
	if sn == "" {
		sn = host
	}
	return targetArg{raw: fmt.Sprintf("%s://%s", u.Scheme, net.JoinHostPort(host, port)), scheme: u.Scheme, host: host, address: addr, sni: sn}, nil
}
func scanTarget(ctx context.Context, t targetArg, profile catalog.Profile, timeout, interval time.Duration) report.Target {
	start := time.Now()
	target := report.Target{ID: t.raw, Tool: catalog.ToolID(t.scheme), Address: t.address, Name: t.host, Verdict: catalog.Pass, Findings: []report.Finding{}, Errors: []report.Error{}, Observations: report.Observations{}}
	var findings []catalog.Finding
	if t.scheme == "tls" {
		o := tlsprobe.Scan(ctx, tlsprobe.Options{Address: t.address, SNI: t.sni, Timeout: timeout, MinInterval: interval})
		target.Observations.TLS = o
		if o.Baseline.Result != tlsprobe.Accepted {
			target.Errors = append(target.Errors, report.Error{Stage: "baseline", Code: defaultCode(o.ErrorCode), Message: "TLS baseline handshake was inconclusive"})
			target.Verdict = catalog.Error
		} else {
			findings = runChecks(catalog.ToolID("tls"), catalog.Observations{"tls": o})
			for _, probe := range o.Inconclusive {
				target.Errors = append(target.Errors, report.Error{Stage: "tls_group", Code: defaultCode(probe.ErrorCode), Message: "TLS group probe was inconclusive"})
			}
			if o.TLS12 != nil && o.TLS12.Result == tlsprobe.Inconclusive {
				target.Errors = append(target.Errors, report.Error{Stage: "tls12", Code: defaultCode(o.TLS12.ErrorCode), Message: "TLS 1.2 probe was inconclusive"})
			}
		}
	} else {
		o, e := sshprobe.ScanWithOptions(ctx, sshprobe.Options{Address: t.address, Timeout: timeout, ClientVersion: version})
		target.Observations.SSH = o
		if e != nil {
			target.Errors = append(target.Errors, report.Error{Stage: "ssh", Code: defaultCode(o.ErrorCode), Message: sanitize.Remote([]byte(e.Error()), 256)})
			target.Verdict = catalog.Error
		} else {
			findings = runChecks(catalog.ToolID("ssh"), catalog.Observations{"ssh": o})
		}
	}
	for _, f := range findings {
		_, spec, ok := catalog.ReasonByCode(string(f.Reason))
		if !ok {
			continue
		}
		anchor := strings.ReplaceAll(string(f.Reason), ".", "")
		finding := report.Finding{
			Check: f.Check, Reason: f.Reason, Outcome: spec.Outcomes[profile], Anchor: spec.Anchors[profile],
			Title: spec.Summary, Observed: report.BoundObserved(f.Observed),
			DocURL: fmt.Sprintf("https://github.com/WEBDEPLOY-Srl/pqgrade/blob/v%s/docs/checks/%s.md#%s", version, f.Check, anchor),
		}
		target.Findings = append(target.Findings, finding)
		if severity(finding.Outcome) > severity(target.Verdict) {
			target.Verdict = finding.Outcome
		}
	}
	target.DurationMS = time.Since(start).Milliseconds()
	return target
}
func runChecks(id catalog.ToolID, observed catalog.Observations) []catalog.Finding {
	var out []catalog.Finding
	for _, tool := range catalog.Default.Tools {
		if tool.ID != id {
			continue
		}
		for _, check := range tool.Checks {
			if check.Run != nil {
				out = append(out, check.Run(observed)...)
			}
		}
		break
	}
	return out
}
func defaultCode(s string) string {
	if s == "" {
		return "protocol"
	}
	return s
}
func severity(o catalog.Outcome) int {
	switch o {
	case catalog.Fail:
		return 4
	case catalog.Warn:
		return 3
	case catalog.Error:
		return 0
	case catalog.Pass:
		return 1
	default:
		return 0
	}
}
func catalogCmd(args []string, out, errOut io.Writer) int {
	fs, jsonOutput := newCatalogFlagSet()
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
func explain(args []string, out, errOut io.Writer) int {
	if len(args) == 1 && (args[0] == "-h" || args[0] == "--help") {
		explainUsage(out)
		return 0
	}
	if len(args) != 1 {
		explainUsage(errOut)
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
func versionCmd(args []string, out, errOut io.Writer) int {
	fs, jsonOutput := newVersionFlagSet()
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
	fmt.Fprintf(out, "pqgrade %s (%s)\n", version, commit)
	return 0
}
func mapEncode(w io.Writer, v any) int {
	if e := json.NewEncoder(w).Encode(v); e != nil {
		return 4
	}
	return 0
}
