// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover/names"
	dnsprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dns"
	quicprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/quic"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

const (
	CommandDiscover CommandName = "discover"
	CommandCheck    CommandName = "check"
)

func init() {
	register(CommandDiscover, "inventory local sockets, names, files and packages", func(prog string, args []string, out, errOut io.Writer) int {
		return runDiscover(prog, args, out, errOut, defaultDiscoveryDeps())
	}, discoverUsage)
	register(CommandCheck, "discover local services or read nmap XML, then grade them", func(prog string, args []string, out, errOut io.Writer) int {
		return runCheck(prog, args, out, errOut, defaultDiscoveryDeps())
	}, checkUsage)
}

// discoveryDeps are the process-facing dependencies of discover and check;
// tests replace them with fixtures.
type discoveryDeps struct {
	privilege  discover.Privilege
	files      discover.FileAccess
	sockets    func(string) ([]discover.RawSocket, []report.Unchecked, error)
	localAddrs func() ([]netip.Addr, error)
	dialer     discover.Dialer
	dnsDialer  dnsprobe.Dialer
	quicSocket quicprobe.Dialer
	clock      discover.Clock
	stdin      io.Reader
	hostname   func() (string, error)
	scanners   map[catalog.Scheme]scannerEntry
	tools      []catalog.Tool
}

func defaultDiscoveryDeps() discoveryDeps {
	return discoveryDeps{
		privilege:  discover.SystemPrivilege{},
		files:      discover.WalkAccess{},
		sockets:    discover.ProcSockets,
		localAddrs: discover.InterfaceAddrs,
		clock:      discover.SystemClock{},
		dnsDialer:  &net.Dialer{},
		stdin:      os.Stdin,
		hostname:   os.Hostname,
		scanners:   scanners,
		tools:      catalog.Default.Tools,
	}
}

// stringList and portList are repeatable flags.
type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

type portList []int

func (l *portList) String() string { return fmt.Sprint(*l) }
func (l *portList) Set(v string) error {
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 65535 {
		return fmt.Errorf("port must be in 1..65535")
	}
	*l = append(*l, n)
	return nil
}

type discoveryFlagOptions struct {
	format, out               *string
	names, allowRoots         stringList
	dkimSelectors             stringList
	resolver                  *string
	skipPorts                 portList
	sniffAll                  *bool
	sniffTimeout, minInterval *time.Duration
	maxNames                  *int
	profile, failOn, fromNmap *string
	timeout                   *time.Duration
	concurrency, maxTargets   *int
	grading                   bool
}

func newDiscoveryFlagSet(prog string, name CommandName, grading bool) (*flag.FlagSet, *discoveryFlagOptions) {
	usage := fmt.Sprintf("usage: %s %s [flags]", prog, name)
	formats := fmt.Sprintf("output format: %s or %s", FormatText, FormatJSON)
	fs := flagSet(string(name), usage)
	o := &discoveryFlagOptions{grading: grading}
	o.format = fs.String(string(FlagFormat), string(FormatAuto), formats)
	o.out = fs.String(string(FlagOut), "", "write report to file")
	fs.Var(&o.names, string(FlagTLSName), "TLS server name, optionally with :port (repeatable)")
	fs.Var(&o.allowRoots, string(FlagAllowRoot), "additional approved root directory for configuration files (repeatable)")
	fs.Var(&o.skipPorts, string(FlagSkipPort), "TCP port to inventory without connecting (repeatable)")
	o.sniffAll = fs.Bool(string(FlagSniffAll), false, "also identify ports on the default skip list (never port 2019)")
	o.sniffTimeout = fs.Duration(string(FlagSniffTimeout), discover.DefaultSniffWait, "wait for a banner or a TLS handshake during identification")
	o.minInterval = fs.Duration(string(FlagMinInterval), discover.LocalMinInterval, "minimum delay between connections to a host (at least 250ms locally, 1s remotely)")
	o.maxNames = fs.Int(string(FlagMaxNames), discover.DefaultMaxNames, "maximum TLS names probed per port")
	if grading {
		fs.Var(&o.dkimSelectors, string(FlagDKIMSelector), "DKIM selector to check (repeatable)")
		o.resolver = fs.String(string(FlagResolver), "", "numeric DNS resolver IP[:port] (default: first nameserver in /etc/resolv.conf)")
		o.profile = fs.String(string(FlagProfile), string(catalog.Pragmatic), fmt.Sprintf("grading profile: %s or %s", catalog.Pragmatic, catalog.CNSA))
		o.failOn = fs.String(string(FlagFailOn), string(catalog.Fail), fmt.Sprintf("exit 1 on %s or %s", catalog.Fail, catalog.Warn))
		o.timeout = fs.Duration(string(FlagTimeout), 10*time.Second, "timeout per handshake")
		o.concurrency = fs.Int(string(FlagConcurrency), 4, "maximum concurrent targets")
		o.maxTargets = fs.Int(string(FlagMaxTargets), discover.DefaultMaxTargets, "maximum targets")
		o.fromNmap = fs.String(string(FlagFromNmap), "", "read open ports from nmap XML (- for stdin) instead of discovering locally")
	}
	return fs, o
}

func discoverUsage(prog string, w io.Writer) {
	fs, _ := newDiscoveryFlagSet(prog, CommandDiscover, false)
	fs.SetOutput(w)
	fs.Usage()
}

func checkUsage(prog string, w io.Writer) {
	fs, _ := newDiscoveryFlagSet(prog, CommandCheck, true)
	fs.SetOutput(w)
	fs.Usage()
}

// resolveFormat picks text for a terminal and JSON otherwise.
func resolveFormat(format OutputFormat, out io.Writer) OutputFormat {
	if format != FormatAuto {
		return format
	}
	if f, ok := out.(*os.File); ok {
		if st, err := f.Stat(); err == nil && st.Mode()&os.ModeCharDevice != 0 {
			return FormatText
		}
	}
	return FormatJSON
}

// discoveryRun holds the validated options of one discover or check run.
type discoveryRun struct {
	format      OutputFormat
	names       []names.Name
	allowRoots  []string
	interval    time.Duration
	profile     catalog.Profile
	failOn      catalog.Outcome
	scanOptions scanOptions
}

// parseDiscoveryFlags validates the shared flags; a non-zero code means the
// run ends with that exit code.
func parseDiscoveryFlags(prog string, fs *flag.FlagSet, o *discoveryFlagOptions, args []string, out, errOut io.Writer) (discoveryRun, int) {
	var run discoveryRun
	if err := parseFlags(fs, args, out, errOut); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return run, -1
		}
		return run, 2
	}
	format, err := ParseOutputFormat(*o.format)
	if err != nil || (format != FormatAuto && format != FormatText && format != FormatJSON) || fs.NArg() != 0 || *o.sniffTimeout <= 0 || *o.minInterval < 0 || *o.maxNames < 1 {
		fmt.Fprintf(errOut, "invalid %s options\n", fs.Name())
		return run, 2
	}
	if o.grading {
		if *o.resolver != "" {
			if _, e := dnsprobe.ParseResolverAddress(*o.resolver); e != nil {
				fmt.Fprintf(errOut, "invalid --resolver: %v\n", e)
				return run, 2
			}
		}
		for _, selector := range o.dkimSelectors {
			if !validDNSSelector(selector) {
				fmt.Fprintf(errOut, "invalid --dkim-selector %q\n", selector)
				return run, 2
			}
		}
	}
	run.format = format
	for _, raw := range o.names {
		n, err := discover.ParseNameFlag(raw)
		if err != nil {
			fmt.Fprintln(errOut, err)
			return run, 2
		}
		run.names = append(run.names, n)
	}
	for _, dir := range o.allowRoots {
		clean, err := discover.ValidateOperatorRoot(dir)
		if err != nil {
			fmt.Fprintln(errOut, allowRootError(dir, err))
			return run, 2
		}
		run.allowRoots = append(run.allowRoots, clean)
	}
	run.interval = *o.minInterval
	if run.interval < discover.LocalMinInterval {
		run.interval = discover.LocalMinInterval
	}
	if o.grading {
		profile, perr := catalog.ParseProfile(*o.profile)
		failOn, ferr := catalog.ParseOutcome(*o.failOn)
		if perr != nil || ferr != nil || (failOn != catalog.Fail && failOn != catalog.Warn) || *o.timeout <= 0 || *o.concurrency < 1 || *o.maxTargets < 1 {
			fmt.Fprintf(errOut, "invalid %s options\n", fs.Name())
			return run, 2
		}
		run.profile, run.failOn = profile, failOn
		run.scanOptions = scanOptions{profile: profile, timeout: *o.timeout, interval: run.interval, concurrency: *o.concurrency, MaxTargets: *o.maxTargets, resolver: *o.resolver}
	}
	return run, 0
}

func validDNSSelector(s string) bool {
	return discover.ValidDKIMSelector(s)
}

func allowRootError(dir string, err error) string {
	var unsafe *discover.UnsafeRootError
	var perr *discover.PathError
	switch {
	case errors.As(err, &unsafe):
		return fmt.Sprintf("unsafe --%s %s: %v", FlagAllowRoot, dir, unsafe)
	case errors.As(err, &perr) && perr.Reason == discover.ReasonNotRegularFile:
		return fmt.Sprintf("--%s %s: not a directory", FlagAllowRoot, dir)
	case errors.As(err, &perr) && perr.Detail != "":
		return fmt.Sprintf("--%s %s: %s", FlagAllowRoot, dir, perr.Detail)
	}
	return fmt.Sprintf("--%s %s: %v", FlagAllowRoot, dir, err)
}

func registeredSchemes(registry map[catalog.Scheme]scannerEntry) map[catalog.Scheme]bool {
	out := map[catalog.Scheme]bool{}
	for s := range registry {
		out[s] = true
	}
	return out
}

func (d discoveryDeps) localOptions(o *discoveryFlagOptions, run discoveryRun, maxTargets int) discover.Options {
	host, _ := d.hostname()
	return discover.Options{
		Privilege:  d.privilege,
		Files:      d.files,
		Sockets:    d.sockets,
		LocalAddrs: d.localAddrs,
		Sniffer:    &discover.Sniffer{Dialer: d.dialer, Clock: d.clock, Wait: *o.sniffTimeout, Interval: run.interval},
		Names:      run.names,
		SniffAll:   *o.sniffAll,
		SkipPorts:  o.skipPorts,
		MaxNames:   *o.maxNames,
		MaxTargets: maxTargets,
		AllowRoots: run.allowRoots,
		Tools:      d.tools,
		Schemes:    registeredSchemes(d.scanners),
		Hostname:   host,
	}
}

// writeDiscoveryReport writes the report to --out or out.
func writeDiscoveryReport(r report.Report, format OutputFormat, path string, out, errOut io.Writer) int {
	format = resolveFormat(format, out)
	var reportFile *os.File
	if path != "" {
		f, err := openReportFile(path)
		if err != nil {
			fmt.Fprintf(errOut, "create report: %v\n", err)
			return 4
		}
		reportFile, out = f, f
	}
	var err error
	if format == FormatJSON {
		err = r.JSON(out)
	} else {
		err = r.Text(out)
	}
	if reportFile != nil {
		if closeErr := reportFile.Close(); err == nil {
			err = closeErr
		}
	}
	if err != nil {
		fmt.Fprintf(errOut, "write report: %v\n", err)
		return 4
	}
	return 0
}

func printNotices(prog string, notices []string, errOut io.Writer) {
	for _, n := range notices {
		fmt.Fprintf(errOut, "%s: %s\n", prog, n)
	}
}

func applyDiscovery(r *report.Report, mode report.Mode, res discover.Result) {
	r.Mode = mode
	r.Privilege = res.Privilege
	r.Inventory = res.Inventory
	r.Unchecked = res.Unchecked
	cov := res.Coverage
	r.Coverage = &cov
}

func unsupportedPlatformExit(r report.Report) bool {
	for _, u := range r.Unchecked {
		if u.Reason == report.UncheckedUnsupportedPlatform {
			return true
		}
	}
	return false
}

// runDiscover inventories the local host without grading anything.
func runDiscover(prog string, args []string, out, errOut io.Writer, deps discoveryDeps) int {
	fs, o := newDiscoveryFlagSet(prog, CommandDiscover, false)
	run, code := parseDiscoveryFlags(prog, fs, o, args, out, errOut)
	if code != 0 {
		if code < 0 {
			return 0
		}
		return code
	}
	res := discover.Local(context.Background(), deps.localOptions(o, run, int(^uint(0)>>1)))
	printNotices(prog, res.Notices, errOut)
	r := report.New(catalog.Pragmatic, version, commit)
	applyDiscovery(&r, report.ModeDiscover, res)
	r.Recount()
	if code := writeDiscoveryReport(r, run.format, *o.out, out, errOut); code != 0 {
		return code
	}
	if unsupportedPlatformExit(r) {
		return 3
	}
	return 0
}
