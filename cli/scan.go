// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	dnsprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dns"
	quicprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/quic"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/starttls"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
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
	resolver                string
	dnsDialer               dnsprobe.Dialer
	quicSocket              quicprobe.Dialer
	dnsFiles                discover.FileAccess
	dnsClients              []dnsprobe.Client
	dnsResolverErr          error
	dnsResolverNotices      []string
	dnsResolverUnchecked    []report.Unchecked
	dnsState                *dnsResolverState
}
type scanner func(ctx context.Context, t targetArg, o scanOptions) report.Target
type scannerEntry struct {
	defaultPort int
	addressKind addressKind
	fn          scanner
}

var scanners = map[catalog.Scheme]scannerEntry{}

func registerScanner(scheme catalog.Scheme, defaultPort int, fn scanner) {
	registerScannerEntry(scheme, scannerEntry{defaultPort: defaultPort, addressKind: addressHostPort, fn: fn})
}

func registerScannerEntry(scheme catalog.Scheme, entry scannerEntry) {
	if _, exists := scanners[scheme]; exists {
		panic("duplicate scanner scheme: " + scheme)
	}
	if entry.addressKind == "" {
		entry.addressKind = addressHostPort
	}
	if _, err := parseAddressKind(string(entry.addressKind)); err != nil {
		panic(err)
	}
	scanners[scheme] = entry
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
			targets[i] = g.run(o.interval, func() report.Target {
				scanCtx := ctx
				cancel := func() {}
				if t.scheme == catalog.SchemeDNSSEC || t.scheme == catalog.SchemeDKIM {
					budget := o.timeout
					if budget <= 0 {
						budget = 5 * time.Second
					}
					scanCtx, cancel = context.WithTimeout(ctx, 3*budget)
				}
				defer cancel()
				return safeTargetScan(t, func() report.Target { return fn(scanCtx, t, o) })
			})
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
	return parseTargetWithScanners(raw, sni, scanners)
}

func parseTargetWithScanners(raw, sni string, registry map[catalog.Scheme]scannerEntry) (targetArg, error) {
	u, e := url.Parse(raw)
	if e != nil || u.Host == "" || u.User != nil || u.Path != "" {
		return targetArg{}, fmt.Errorf("invalid target %q; expected %s://host[:port], %s://host[:port], %s://host[:port], or %s://host[:port]", raw, catalog.SchemeTLS, catalog.SchemeSSH, catalog.SchemeSMTP, catalog.SchemeIMAP)
	}
	scheme, err := parseTargetScheme(u.Scheme, registry)
	if err != nil {
		return targetArg{}, err
	}
	if scheme == catalog.SchemeSSH && sni != "" {
		return targetArg{}, fmt.Errorf("sni is not supported for %s targets", catalog.SchemeSSH)
	}
	entry := registry[scheme]
	host := u.Hostname()
	if host == "" {
		return targetArg{}, fmt.Errorf("invalid target %q; host is required", raw)
	}
	if entry.addressKind == addressNameOnly {
		return parseNameOnlyTarget(raw, sni, u, scheme, host)
	}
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

func parseNameOnlyTarget(raw, sni string, u *url.URL, scheme catalog.Scheme, host string) (targetArg, error) {
	if sni != "" {
		return targetArg{}, fmt.Errorf("name-only targets do not support --sni")
	}
	if u.Port() != "" || strings.HasSuffix(u.Host, ":") {
		return targetArg{}, fmt.Errorf("invalid target %q; name-only targets do not accept a port", raw)
	}
	if u.RawQuery != "" || u.ForceQuery {
		return targetArg{}, fmt.Errorf("invalid target %q; name-only targets do not accept a query", raw)
	}
	if u.Fragment != "" || u.RawFragment != "" || strings.Contains(raw, "#") {
		return targetArg{}, fmt.Errorf("invalid target %q; name-only targets do not accept a fragment", raw)
	}
	for i := 0; i < len(host); i++ {
		if host[i] > 127 {
			return targetArg{}, fmt.Errorf("invalid target %q; use punycode for non-ASCII DNS names", raw)
		}
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if _, err := netip.ParseAddr(host); err == nil {
		return targetArg{}, fmt.Errorf("invalid target %q; expected a DNS name, not an IP literal", raw)
	}
	if len(host) == 0 || len(host) > 253 {
		return targetArg{}, fmt.Errorf("invalid target %q; DNS name must contain 1..253 bytes", raw)
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return targetArg{}, fmt.Errorf("invalid target %q; invalid DNS name: labels must contain 1..63 characters", raw)
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
				return targetArg{}, fmt.Errorf("invalid target %q; invalid DNS name: labels may contain only a-z, 0-9, underscore, or hyphen", raw)
			}
		}
	}
	return targetArg{raw: fmt.Sprintf("%s://%s", scheme, host), scheme: scheme, name: host, address: host}, nil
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
			findings = catalog.RunChecks(catalog.ToolTLS, catalog.Observations{catalog.ObservationTLS: o})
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
			findings = catalog.RunChecks(catalog.ToolSSH, catalog.Observations{catalog.ObservationSSH: o})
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
	if result.TLS != nil {
		if result.Protocol == catalog.UpgradeSMTP {
			target.Observations.STARTTLS = report.NewSMTPStartTLSObservation(result.Greeting, result.EHLOExtensions, result.Offered, result.TLS)
		} else {
			target.Observations.STARTTLS = report.NewIMAPStartTLSObservation(result.Greeting, result.Capabilities, result.Offered, result.TLS)
		}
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
	appendReportFindings(&target, catalog.RunChecks(tool, observations), options.profile)
	target.DurationMS = time.Since(started).Milliseconds()
	return target
}

func appendReportFindings(target *report.Target, findings []catalog.Finding, profile catalog.Profile) {
	target.AppendFindings(findings, profile, checkDocURL)
}

// checkDocURL is the documentation link of a finding: the check guide of the
// running release, anchored at the reason.
func checkDocURL(check catalog.CheckID, reason catalog.Reason) string {
	return fmt.Sprintf("https://github.com/WEBDEPLOY-Srl/pqcmap/blob/v%s/docs/checks/%s.md#%s", version, check, strings.ReplaceAll(string(reason), ".", ""))
}

func defaultCode(s codes.ErrorCode) codes.ErrorCode {
	if s == "" {
		return codes.CodeProtocol
	}
	return s
}
