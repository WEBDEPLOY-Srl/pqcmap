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
	"github.com/WEBDEPLOY-Srl/pqgrade/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/tlsprobe"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

type targetArg struct {
	raw, scheme, address, sni, name, addressOverride, source string
	host                                                     *string
}
type scanOptions struct {
	profile                 string
	timeout, interval       time.Duration
	concurrency, MaxTargets int
}
type scanner func(ctx context.Context, t targetArg, o scanOptions) report.Target

var scanners = map[string]scanner{}

func registerScanner(scheme string, fn scanner) {
	if _, exists := scanners[scheme]; exists {
		panic("duplicate scanner scheme: " + scheme)
	}
	scanners[scheme] = fn
}
func init() {
	registerScanner("tls", func(ctx context.Context, t targetArg, o scanOptions) report.Target { return scanKnownTarget(ctx, t, o) })
	registerScanner("ssh", func(ctx context.Context, t targetArg, o scanOptions) report.Target { return scanKnownTarget(ctx, t, o) })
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
		return fmt.Errorf("more than %d targets; raise --max-targets", cap)
	}
	return nil
}
func runTargets(ctx context.Context, ts []targetArg, o scanOptions) []report.Target {
	return runTargetsWithScanners(ctx, ts, o, scanners)
}

func runTargetsWithScanners(ctx context.Context, ts []targetArg, o scanOptions, registry map[string]scanner) []report.Target {
	if o.MaxTargets == 0 {
		o.MaxTargets = 256
	}
	if err := targetLimitError(len(ts), o.MaxTargets); err != nil {
		return nil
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
			fn, ok := registry[t.scheme]
			if !ok {
				return
			}
			targets[i] = g.run(o.interval, func() report.Target { return safeTargetScan(t, func() report.Target { return fn(ctx, t, o) }) })
		}()
	}
	wg.Wait()
	return targets
}
func parseTarget(raw, sni string) (targetArg, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" || u.User != nil || u.Path != "" {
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
	if portNumber == 2019 {
		return targetArg{}, fmt.Errorf("port 2019 (Caddy admin API) is never probed")
	}
	if _, ok := scanners[u.Scheme]; !ok {
		return targetArg{}, fmt.Errorf("unknown target scheme %q", u.Scheme)
	}
	port = strconv.Itoa(portNumber)
	addr := net.JoinHostPort(host, port)
	sn := sni
	if sn == "" {
		sn = host
	}
	name := host
	return targetArg{raw: fmt.Sprintf("%s://%s", u.Scheme, net.JoinHostPort(host, port)), scheme: u.Scheme, name: name, address: addr, sni: sn}, nil
}
func safeTargetScan(target targetArg, scan func() report.Target) (result report.Target) {
	defer func() {
		if recover() != nil {
			result = report.Target{
				ID: target.raw, Tool: catalog.ToolID(target.scheme), Address: target.address, Name: target.name, Host: target.host, Source: target.source,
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
func scanKnownTarget(ctx context.Context, t targetArg, o scanOptions) report.Target {
	start := time.Now()
	address := t.address
	if t.addressOverride != "" {
		address = t.addressOverride
	}
	target := report.Target{ID: t.raw, Tool: catalog.ToolID(t.scheme), Address: address, Name: t.name, Host: t.host, Source: t.source, Verdict: catalog.Pass, Findings: []report.Finding{}, Errors: []report.Error{}, Observations: report.Observations{}}
	var findings []catalog.Finding
	if t.scheme == "tls" {
		o := tlsprobe.Scan(ctx, tlsprobe.Options{Address: address, SNI: t.sni, Timeout: o.timeout, MinInterval: o.interval})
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
		o, e := sshprobe.ScanWithOptions(ctx, sshprobe.Options{Address: address, Timeout: o.timeout, ClientVersion: version})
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
			Check: f.Check, Reason: f.Reason, Outcome: spec.Outcomes[catalog.Profile(o.profile)], Anchor: spec.Anchors[catalog.Profile(o.profile)],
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
