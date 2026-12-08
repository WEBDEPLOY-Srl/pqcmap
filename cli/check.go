// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover/names"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqcmap/local"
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
	run.scanOptions.quicSocket = deps.quicSocket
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
	var discoveredSelectors []discover.DKIMSelector
	var selectorDomains []string
	var selectorIssues []discover.DKIMSelectorIssue
	selectorTruncated := false
	if _, ok := deps.scanners[catalog.SchemeDKIM]; ok {
		discovery := discover.DiscoverDKIMSelectorDetails(deps.files)
		discoveredSelectors, selectorDomains = discovery.Selectors, discovery.Domains
		selectorIssues, selectorTruncated = discovery.Issues, discovery.Truncated
	}
	appendDNSCheckCandidates(&res, run, o.dkimSelectors, discoveredSelectors, selectorDomains, selectorIssues, selectorTruncated, deps.scanners)
	targets, err := candidateTargets(res.Candidates)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	for _, target := range targets {
		if target.scheme == catalog.SchemeDNSSEC || target.scheme == catalog.SchemeDKIM {
			var selection dnsResolverSelection
			run.scanOptions, selection = configureDNSClients(run.scanOptions, deps.files, deps.dnsDialer, run.allowRoots...)
			res.Unchecked = append(res.Unchecked, selection.unchecked...)
			res.Notices = append(res.Notices, selection.notices...)
			break
		}
	}
	printNotices(prog, res.Notices, errOut)
	targets, ctx, audits := prepareAudits(ctx, targets, run.allowRoots, deps.privilege, deps.files)
	r := report.New(run.profile, version, commit)
	applyDiscovery(&r, report.ModeCheck, res)
	graded, err := runTargetsWithScanners(ctx, targets, run.scanOptions, deps.scanners)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 2
	}
	graded = dedupeDNSSECZoneTargets(graded)
	for _, target := range graded {
		for _, finding := range target.Findings {
			if finding.Reason == catalog.ReasonZoneInconclusive {
				r.Unchecked = append(r.Unchecked, report.Unchecked{Kind: report.UncheckedKindName, Subject: target.Name, Reason: report.UncheckedUnreachable, Detail: "DNSSEC apex resolution was inconclusive; no zone grade emitted"})
				break
			}
		}
	}
	r.Targets, r.Unchecked = audits.apply(graded, r.Unchecked)
	certificatePaths := excludeAuditedCertificatePaths(audits.certificatePaths(), r.Targets)
	certificateTargets, certificateUnchecked := runCertificateReferences(ctx, certificatePaths, local.Options{
		AllowRoots: run.allowRoots, Profile: run.profile, Privilege: deps.privilege, Files: deps.files, DocURL: checkDocURL,
	})
	for _, candidate := range certificateTargets {
		duplicate := false
		for _, existing := range r.Targets {
			if existing.Tool == catalog.ToolX509File && existing.Address == candidate.Address {
				duplicate = true
				break
			}
		}
		if !duplicate {
			r.Targets = append(r.Targets, candidate)
		}
	}
	r.Unchecked = mergeUnchecked(r.Unchecked, certificateUnchecked)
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

func appendDNSCheckCandidates(res *discover.Result, run discoveryRun, selectors []string, discovered []discover.DKIMSelector, selectorDomains []string, selectorIssues []discover.DKIMSelectorIssue, selectorTruncated bool, registry map[catalog.Scheme]scannerEntry) {
	_, dnssecRegistered := registry[catalog.SchemeDNSSEC]
	_, dkimRegistered := registry[catalog.SchemeDKIM]
	if selectorTruncated {
		res.Unchecked = append(res.Unchecked, report.Unchecked{Kind: report.UncheckedKindName, Subject: "DKIM selector discovery", Reason: report.UncheckedTruncated, Detail: "configuration input cap exceeded"})
	}
	for _, issue := range selectorIssues {
		res.Unchecked = append(res.Unchecked, report.Unchecked{Kind: report.UncheckedKindFile, Subject: issue.Subject, Reason: issue.Reason, Detail: issue.Detail})
	}
	seen := map[string]bool{}
	for _, candidate := range res.Candidates {
		seen[candidate.ID] = true
	}
	maxTargets := run.scanOptions.MaxTargets
	if maxTargets < 1 {
		maxTargets = 256
	}
	omitted := 0
	addCandidate := func(c discover.Candidate) {
		if seen[c.ID] {
			return
		}
		if len(res.Candidates) >= maxTargets {
			omitted++
			return
		}
		res.Candidates = append(res.Candidates, c)
		seen[c.ID] = true
	}
	normalizeDomain := func(raw string) string {
		clean, ok := names.Clean(raw)
		if !ok || !strings.Contains(clean, ".") {
			return ""
		}
		return clean
	}
	if dnssecRegistered {
		zoneInputs := append([]string(nil), res.DNSZones...)
		for _, name := range run.names {
			zoneInputs = append(zoneInputs, name.Name)
		}
		for _, candidate := range res.Candidates {
			if candidate.Scheme == catalog.SchemeTLS && candidate.SNI != "" {
				zoneInputs = append(zoneInputs, candidate.SNI)
			}
			if candidate.Scheme == catalog.SchemeDNSSEC {
				prefix := string(catalog.SchemeDNSSEC) + "://"
				if domain, ok := strings.CutPrefix(candidate.ID, prefix); ok {
					zoneInputs = append(zoneInputs, domain)
				}
			}
		}
		zones, omittedZones := discover.DNSZoneCandidates(zoneInputs)
		if omittedZones > 0 {
			res.Unchecked = append(res.Unchecked, report.Unchecked{Kind: report.UncheckedKindName, Subject: "DNSSEC zone candidates", Reason: report.UncheckedTruncated, Detail: fmt.Sprintf("%d zone candidate(s) beyond cap 32", omittedZones)})
		}
		for _, domain := range zones {
			addCandidate(discover.Candidate{ID: discover.NameTargetID(catalog.SchemeDNSSEC, domain), Scheme: catalog.SchemeDNSSEC, Source: report.TargetSourceDiscovery})
		}
	}
	if dkimRegistered {
		mailSet := map[string]bool{}
		for _, raw := range res.MailDomains {
			if domain := normalizeDomain(raw); domain != "" {
				mailSet[domain] = true
			}
		}
		for _, raw := range selectorDomains {
			if domain := normalizeDomain(raw); domain != "" {
				mailSet[domain] = true
			}
		}
		for _, found := range discovered {
			if domain := normalizeDomain(found.Domain); domain != "" && validDNSSelector(found.Selector) {
				mailSet[domain] = true
			}
		}
		domains := make([]string, 0, len(mailSet))
		for domain := range mailSet {
			domains = append(domains, domain)
		}
		sort.Strings(domains)
		for _, domain := range domains {
			candidateSelectors := map[string]bool{}
			for _, selector := range selectors {
				if validDNSSelector(selector) {
					candidateSelectors[strings.ToLower(selector)] = true
				}
			}
			for _, found := range discovered {
				if strings.EqualFold(found.Domain, domain) && validDNSSelector(found.Selector) {
					candidateSelectors[strings.ToLower(found.Selector)] = true
				}
			}
			if len(candidateSelectors) == 0 {
				res.Unchecked = append(res.Unchecked, report.Unchecked{Kind: report.UncheckedKindName, Subject: domain, Reason: report.UncheckedDKIMSelectorUnknown, Detail: "pass --dkim-selector"})
				continue
			}
			ordered := make([]string, 0, len(candidateSelectors))
			for selector := range candidateSelectors {
				ordered = append(ordered, selector)
			}
			sort.Strings(ordered)
			for _, selector := range ordered {
				name := selector + "._domainkey." + domain
				addCandidate(discover.Candidate{ID: discover.NameTargetID(catalog.SchemeDKIM, name), Scheme: catalog.SchemeDKIM, Source: report.TargetSourceDiscovery})
			}
		}
	}
	if omitted > 0 {
		res.Unchecked = append(res.Unchecked, report.Unchecked{Kind: report.UncheckedKindName, Subject: "DNS check candidates", Reason: report.UncheckedTruncated, Detail: fmt.Sprintf("%d candidate(s) beyond --max-targets", omitted)})
	}
}

func dedupeDNSSECZoneTargets(targets []report.Target) []report.Target {
	seen := map[string]bool{}
	out := make([]report.Target, 0, len(targets))
	for _, target := range targets {
		if target.Tool != catalog.ToolDNSSECZone {
			out = append(out, target)
			continue
		}
		name := strings.TrimSuffix(strings.ToLower(target.Name), ".")
		if name == "" {
			name = target.ID
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		target.ID = discover.NameTargetID(catalog.SchemeDNSSEC, name)
		target.Name = name
		target.Address = name
		out = append(out, target)
	}
	return out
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
