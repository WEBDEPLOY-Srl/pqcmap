// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// stdinArgument names standard input for --from-nmap.
const stdinArgument = "-"

// maxErrorText bounds hostile-input error text printed to stderr.
const maxErrorText = 512

// runCheck discovers local services, or reads an nmap XML file, and grades
// every identified service and audit file through the shared target path.
func runCheck(prog string, args []string, out, errOut io.Writer, deps discoveryDeps) int {
	fs, o := newDiscoveryFlagSet(prog, CommandCheck, true)
	run, code := parseDiscoveryFlags(prog, fs, o, args, out, errOut)
	if code != 0 {
		if code < 0 {
			return 0
		}
		return code
	}
	ctx := context.Background()
	var res discover.Result
	if *o.fromNmap != "" {
		scan, code := readNmapInput(*o.fromNmap, deps, errOut)
		if code != 0 {
			return code
		}
		interval, raised := discover.RemoteInterval(*o.minInterval)
		if raised {
			fmt.Fprintf(errOut, "%s: --%s raised to %s for remote hosts\n", prog, FlagMinInterval, interval)
		}
		run.scanOptions.interval = interval
		res = discover.Remote(ctx, scan, discover.Options{
			NewSniffer: func() *discover.Sniffer {
				return &discover.Sniffer{Dialer: deps.dialer, Clock: deps.clock, Wait: *o.sniffTimeout, Interval: interval}
			},
			Names:      run.names,
			Tools:      deps.tools,
			SniffAll:   *o.sniffAll,
			SkipPorts:  o.skipPorts,
			MaxNames:   *o.maxNames,
			MaxTargets: *o.maxTargets,
			Schemes:    registeredSchemes(deps.scanners),
		})
	} else {
		res = discover.Local(ctx, deps.localOptions(o, run, *o.maxTargets))
	}
	printNotices(prog, res.Notices, errOut)
	targets, err := candidateTargets(res.Candidates)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	targets, ctx, audits := prepareAudits(ctx, targets, run.allowRoots, deps.privilege, deps.files)
	r := report.New(run.profile, version, commit)
	applyDiscovery(&r, report.ModeCheck, res)
	graded, err := runTargetsWithScanners(ctx, targets, run.scanOptions, deps.scanners)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	r.Targets, r.Unchecked = audits.apply(graded, r.Unchecked)
	r.Recount()
	if code := writeDiscoveryReport(r, run.format, *o.out, out, errOut); code != 0 {
		return code
	}
	exit := scanExitCode(r, run.failOn)
	if exit == 0 && unsupportedPlatformExit(r) {
		return 3
	}
	return exit
}

// readNmapInput reads --from-nmap. Only "-" (stdin) is wired here.
func readNmapInput(arg string, deps discoveryDeps, errOut io.Writer) (*discover.NmapScan, int) {
	if arg != stdinArgument {
		// TODO(integration): open FILE with cli/input.go openOperatorFile(arg, discover.MaxNmapBytes) once W1 has merged.
		fmt.Fprintf(errOut, "--%s FILE is not available in this build; pipe the file with --%s -\n", FlagFromNmap, FlagFromNmap)
		return nil, 2
	}
	scan, err := discover.ReadNmapXML(deps.stdin)
	var tooLarge *discover.ErrTooLarge
	switch {
	case errors.As(err, &tooLarge):
		fmt.Fprintf(errOut, "nmap XML %v\n", err)
		return nil, 2
	case errors.Is(err, discover.ErrInvalidNmap):
		fmt.Fprintln(errOut, sanitize.Remote([]byte(err.Error()), maxErrorText))
		return nil, 2
	case err != nil:
		fmt.Fprintf(errOut, "read nmap XML: %s\n", sanitize.Remote([]byte(err.Error()), maxErrorText))
		return nil, 2
	}
	return scan, 0
}

// candidateTargets turns discovery candidates into scan targets. Network
// candidates go through the shared parseTarget (so port 2019 and unknown
// schemes are rejected exactly as for scan); audit candidates carry a path.
func candidateTargets(cands []discover.Candidate) ([]targetArg, error) {
	out := make([]targetArg, 0, len(cands))
	for _, c := range cands {
		if c.Path != "" {
			out = append(out, targetArg{raw: c.ID, scheme: c.Scheme, address: c.Path, name: c.Path, source: c.Source, host: c.Host})
			continue
		}
		t, err := parseTarget(c.ID, c.SNI)
		if err != nil {
			return nil, err
		}
		if c.Scheme != t.scheme {
			return nil, fmt.Errorf("candidate %s: scheme mismatch", c.ID)
		}
		t.addressOverride = c.Dial
		t.source = c.Source
		t.host = c.Host
		out = append(out, t)
	}
	return out, nil
}
