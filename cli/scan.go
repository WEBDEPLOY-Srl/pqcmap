// SPDX-License-Identifier: Apache-2.0
package cli

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/starttls"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/tlsprobe"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

type targetArg struct {
	raw, address, sni, name, addressOverride string
	scheme                                   catalog.Scheme
	host                                     *string
	source                                   report.TargetSource
}
type scanOptions struct {
	profile                 catalog.Profile
	timeout, interval       time.Duration
	concurrency, MaxTargets int
}
type scanner func(ctx context.Context, t targetArg, o scanOptions) report.Target
type scannerEntry struct {
	defaultPort int
	fn          scanner
}

var scanners = map[catalog.Scheme]scannerEntry{}

func registerScanner(scheme catalog.Scheme, defaultPort int, fn scanner) {
	if _, exists := scanners[scheme]; exists {
		panic("duplicate scanner scheme: " + scheme)
	}
	scanners[scheme] = scannerEntry{defaultPort: defaultPort, fn: fn}
}
func init() {
	registerScanner(catalog.SchemeTLS, 443, func(ctx context.Context, t targetArg, o scanOptions) report.Target { return scanKnownTarget(ctx, t, o) })
	registerScanner(catalog.SchemeSSH, 22, func(ctx context.Context, t targetArg, o scanOptions) report.Target { return scanKnownTarget(ctx, t, o) })
	registerScanner(catalog.SchemeSMTP, 25, scanSMTP)
	registerScanner(catalog.SchemeIMAP, 143, scanIMAP)
}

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
func targetLimitError(count, cap int) error {
	if cap <= 0 {
		cap = 256
	}
	if count > cap {
		return fmt.Errorf("more than %d targets; raise --%s", cap, FlagMaxTargets)
	}
	return nil
}
func runTargets(ctx context.Context, ts []targetArg, o scanOptions) ([]report.Target, error) {
	return runTargetsWithScanners(ctx, ts, o, scanners)
}

func runTargetsWithScanners(ctx context.Context, ts []targetArg, o scanOptions, registry map[catalog.Scheme]scannerEntry) ([]report.Target, error) {
	if o.MaxTargets == 0 {
		o.MaxTargets = 256
	}
	if err := targetLimitError(len(ts), o.MaxTargets); err != nil {
		return nil, err
	}
	for _, t := range ts {
		if _, ok := registry[t.scheme]; !ok {
			return nil, fmt.Errorf("unknown target scheme %q", t.scheme)
		}
		if !strings.HasPrefix(string(t.scheme), string(catalog.SchemeAuditPrefix)) && isCaddyAdminAddress(effectiveAddress(t)) {
			return nil, fmt.Errorf("port 2019 (Caddy admin API) is never probed")
		}
	}
	if o.concurrency < 1 {
		o.concurrency = 1
	}
	sem := make(chan struct{}, o.concurrency)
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
			host := t.name
			g := gates[host]
			if g == nil {
				g = &hostGate{}
				gates[host] = g
			}
			mu.Unlock()
			fn := registry[t.scheme].fn
			targets[i] = g.run(o.interval, func() report.Target { return safeTargetScan(t, func() report.Target { return fn(ctx, t, o) }) })
		}()
	}
	wg.Wait()
	return targets, nil
}

func effectiveAddress(t targetArg) string {
	if t.addressOverride != "" {
		return t.addressOverride
	}
	return t.address
}

func isCaddyAdminAddress(address string) bool {
	_, port, err := net.SplitHostPort(address)
	if err != nil {
		return false
	}
	portNumber, err := strconv.Atoi(port)
	return err == nil && portNumber == 2019
}

func parseTarget(raw, sni string) (targetArg, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" || u.User != nil || u.Path != "" {
		return targetArg{}, fmt.Errorf("invalid target %q; expected %s://host[:port], %s://host[:port], %s://host[:port], or %s://host[:port]", raw, catalog.SchemeTLS, catalog.SchemeSSH, catalog.SchemeSMTP, catalog.SchemeIMAP)
	}
	scheme, err := ParseTargetScheme(u.Scheme)
	if err != nil {
		return targetArg{}, err
	}
	if scheme == catalog.SchemeSSH && sni != "" {
		return targetArg{}, fmt.Errorf("sni is not supported for %s targets", catalog.SchemeSSH)
	}
	entry := scanners[scheme]
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = strconv.Itoa(entry.defaultPort)
	}
	portNumber, err := strconv.Atoi(port)
	if err != nil || portNumber < 1 || portNumber > 65535 {
		return targetArg{}, fmt.Errorf("invalid target %q; port must be in 1..65535", raw)
	}
	if portNumber == 2019 {
		return targetArg{}, fmt.Errorf("port 2019 (Caddy admin API) is never probed")
	}
	port = strconv.Itoa(portNumber)
	addr := net.JoinHostPort(host, port)
	sn := sni
	if sn == "" {
		sn = host
	}
	name := sn
	return targetArg{raw: fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port)), scheme: scheme, name: name, address: addr, sni: sn}, nil
}
func safeTargetScan(target targetArg, scan func() report.Target) (result report.Target) {
	defer func() {
		if recover() != nil {
			result = report.Target{
				ID: target.raw, Tool: catalog.ToolIDForScheme(target.scheme), Address: effectiveAddress(target), Name: target.name, Host: target.host, Source: target.source,
				Verdict: catalog.Error, Findings: []report.Finding{}, Observations: report.Observations{},
				Errors: []report.Error{{Stage: codes.StageInternal, Code: codes.CodeProtocol, Message: "target probe panicked"}},
			}
		}
	}()
	return scan()
}
func scanExitCode(r report.Report, failOn catalog.Outcome) int {
	failed, hasError := false, false
	for _, t := range r.Targets {
		if len(t.Errors) > 0 {
			hasError = true
			for _, targetErr := range t.Errors {
				if targetErr.Stage == codes.StageInternal {
					return 4
				}
			}
		}
		for _, f := range t.Findings {
			if f.Outcome == catalog.Error {
				hasError = true
			}
			if failOn == catalog.Warn && (f.Outcome == catalog.Warn || f.Outcome == catalog.Fail) {
				failed = true
			}
			if failOn == catalog.Fail && f.Outcome == catalog.Fail {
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
func scanKnownTarget(ctx context.Context, t targetArg, o scanOptions) report.Target {
	start := time.Now()
	address := t.address
	if t.addressOverride != "" {
		address = t.addressOverride
	}
	target := report.Target{ID: t.raw, Tool: catalog.ToolIDForScheme(t.scheme), Address: address, Name: t.name, Host: t.host, Source: t.source, Verdict: catalog.Pass, Findings: []report.Finding{}, Errors: []report.Error{}, Observations: report.Observations{}}
	var findings []catalog.Finding
	if t.scheme == catalog.SchemeTLS {
		o := tlsprobe.Scan(ctx, tlsprobe.Options{Address: address, SNI: t.sni, Timeout: o.timeout, MinInterval: o.interval})
		target.Observations.TLS = o
		if o.Baseline.Result != tlsprobe.Accepted {
			target.Errors = append(target.Errors, report.Error{Stage: codes.StageBaseline, Code: defaultCode(o.ErrorCode), Message: "TLS baseline handshake was inconclusive"})
			target.Verdict = catalog.Error
		} else {
			findings = runChecks(catalog.ToolTLS, catalog.Observations{catalog.ObservationTLS: o})
			for _, probe := range o.Inconclusive {
				target.Errors = append(target.Errors, report.Error{Stage: codes.StageTLSGroup, Code: defaultCode(probe.ErrorCode), Message: "TLS group probe was inconclusive"})
			}
			if o.TLS12 != nil && o.TLS12.Result == tlsprobe.Inconclusive {
				target.Errors = append(target.Errors, report.Error{Stage: codes.StageTLS12, Code: defaultCode(o.TLS12.ErrorCode), Message: "TLS 1.2 probe was inconclusive"})
			}
		}
	} else {
		o, e := sshprobe.ScanWithOptions(ctx, sshprobe.Options{Address: address, Timeout: o.timeout, ClientVersion: version})
		target.Observations.SSH = o
		if e != nil {
			target.Errors = append(target.Errors, report.Error{Stage: codes.StageSSH, Code: defaultCode(o.ErrorCode), Message: sanitize.Remote([]byte(e.Error()), 256)})
			target.Verdict = catalog.Error
		} else {
			findings = runChecks(catalog.ToolSSH, catalog.Observations{catalog.ObservationSSH: o})
		}
	}
	appendReportFindings(&target, findings, o.profile)
	target.DurationMS = time.Since(start).Milliseconds()
	return target
}

func scanSMTP(ctx context.Context, t targetArg, options scanOptions) report.Target {
	return scanSTARTTLS(ctx, t, options, catalog.ToolSMTPSTARTTLS, starttls.ScanSMTP)
}

func scanIMAP(ctx context.Context, t targetArg, options scanOptions) report.Target {
	return scanSTARTTLS(ctx, t, options, catalog.ToolIMAPSTARTTLS, starttls.ScanIMAP)
}

func scanSTARTTLS(ctx context.Context, t targetArg, options scanOptions, tool catalog.ToolID, scan func(context.Context, starttls.Options) starttls.Observation) report.Target {
	started := time.Now()
	address := effectiveAddress(t)
	result := scan(ctx, starttls.Options{Address: address, SNI: t.sni, Timeout: options.timeout, MinInterval: options.interval})
	target := report.Target{ID: t.raw, Tool: tool, Address: address, Name: t.name, Host: t.host, Source: t.source, Verdict: catalog.Pass, Findings: []report.Finding{}, Errors: []report.Error{}, Observations: report.Observations{}}
	if result.Protocol == catalog.UpgradeSMTP {
		target.Observations.STARTTLS = report.NewSMTPStartTLSObservation(result.Greeting, result.EHLOExtensions, result.Offered, result.TLS)
	} else {
		target.Observations.STARTTLS = report.NewIMAPStartTLSObservation(result.Greeting, result.Capabilities, result.Offered, result.TLS)
	}
	var observations catalog.Observations = catalog.Observations{catalog.ObservationSTARTTLS: result}
	if result.Outcome == starttls.OfferInconclusive || result.ErrorCode != codes.CodeUnset {
		code := result.ErrorCode
		if code == codes.CodeUnset {
			code = codes.CodeProtocol
		}
		target.Errors = append(target.Errors, report.Error{Stage: codes.StageSTARTTLS, Code: code, Message: "STARTTLS negotiation was inconclusive"})
	}
	if result.TLS != nil {
		target.Observations.TLS = *result.TLS
		if result.Outcome == starttls.OfferYes && result.TLS.Baseline.Result == tlsprobe.Accepted {
			observations[catalog.ObservationTLS] = *result.TLS
			if len(result.TLS.Inconclusive) > 0 {
				for _, probe := range result.TLS.Inconclusive {
					target.Errors = append(target.Errors, report.Error{Stage: codes.StageTLSGroup, Code: defaultCode(probe.ErrorCode), Message: "TLS group probe was inconclusive"})
				}
			}
			if result.TLS.TLS12 != nil && result.TLS.TLS12.Result == tlsprobe.Inconclusive {
				target.Errors = append(target.Errors, report.Error{Stage: codes.StageTLS12, Code: defaultCode(result.TLS.TLS12.ErrorCode), Message: "TLS 1.2 probe was inconclusive"})
			}
		}
	}
	appendReportFindings(&target, runChecks(tool, observations), options.profile)
	target.DurationMS = time.Since(started).Milliseconds()
	return target
}

func appendReportFindings(target *report.Target, findings []catalog.Finding, profile catalog.Profile) {
	for _, finding := range findings {
		spec, ok := catalog.ReasonFor(target.Tool, finding.Reason)
		if !ok {
			continue
		}
		anchor := strings.ReplaceAll(string(finding.Reason), ".", "")
		reportFinding := report.Finding{
			Check: finding.Check, Reason: finding.Reason, Outcome: spec.Outcomes[profile], Anchor: spec.Anchors[profile],
			Title: spec.Summary, Observed: report.BoundObserved(finding.Observed),
			DocURL: fmt.Sprintf("https://github.com/WEBDEPLOY-Srl/pqgrade/blob/v%s/docs/checks/%s.md#%s", version, finding.Check, anchor),
		}
		target.Findings = append(target.Findings, reportFinding)
		if severity(reportFinding.Outcome) > severity(target.Verdict) {
			target.Verdict = reportFinding.Outcome
		}
	}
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
func defaultCode(s codes.ErrorCode) codes.ErrorCode {
	if s == "" {
		return codes.CodeProtocol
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
