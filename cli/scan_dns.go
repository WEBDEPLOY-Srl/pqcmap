// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	dnschecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/dns"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	dkimprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dkim"
	dnsprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dns"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

type dnsObservation = dnsprobe.ZoneObservation
type dkimObservation = dkimprobe.Observation

func init() {
	registerScannerEntry(catalog.SchemeDNSSEC, scannerEntry{addressKind: addressNameOnly, fn: scanDNSSEC})
	registerScannerEntry(catalog.SchemeDKIM, scannerEntry{addressKind: addressNameOnly, fn: scanDKIM})
}
func dnsClient(ctx context.Context, o scanOptions) ([]dnsprobe.Client, error) {
	if o.dnsResolverErr != nil {
		return nil, o.dnsResolverErr
	}
	if o.dnsClients != nil {
		return o.dnsClients, nil
	}
	selection, err := dnsResolvers(o.resolver, o.dnsFiles)
	if err != nil {
		return nil, err
	}
	return dnsClients(selection.servers, o.dnsDialer, o.timeout), nil
}

func dnsClients(servers []string, dialer dnsprobe.Dialer, timeout time.Duration) []dnsprobe.Client {
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	clients := make([]dnsprobe.Client, 0, len(servers))
	for _, server := range servers {
		clients = append(clients, dnsprobe.Client{Socket: dialer, Resolver: server, Timeout: timeout})
	}
	return clients
}

func configureDNSClients(options scanOptions, files discover.FileAccess, dialer dnsprobe.Dialer, extraRoots ...string) (scanOptions, dnsResolverSelection) {
	options.dnsFiles = files
	options.dnsDialer = dialer
	selection, err := dnsResolvers(options.resolver, files, extraRoots...)
	options.dnsResolverErr = err
	options.dnsResolverNotices = selection.notices
	options.dnsResolverUnchecked = append([]report.Unchecked(nil), selection.unchecked...)
	if err == nil {
		options.dnsClients = dnsClients(selection.servers, dialer, options.timeout)
		options.dnsState = newDNSResolverState()
	}
	return options, selection
}

type dnsResolverState struct {
	mu        sync.Mutex
	preferred string
	timedOut  map[string]bool
}

func newDNSResolverState() *dnsResolverState {
	return &dnsResolverState{timedOut: map[string]bool{}}
}

func (s *dnsResolverState) order(clients []dnsprobe.Client) []dnsprobe.Client {
	if s == nil {
		return clients
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []dnsprobe.Client
	appendMatching := func(when func(string) bool) {
		for _, client := range clients {
			if when(client.Resolver) {
				out = append(out, client)
			}
		}
	}
	if s.preferred != "" && !s.timedOut[s.preferred] {
		appendMatching(func(server string) bool { return server == s.preferred })
	}
	appendMatching(func(server string) bool { return server != s.preferred && !s.timedOut[server] })
	appendMatching(func(server string) bool { return s.timedOut[server] })
	return out
}

func (s *dnsResolverState) observe(server string, err error) {
	if s == nil {
		return
	}
	var networkError net.Error
	timedOut := errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &networkError) && networkError.Timeout())
	s.mu.Lock()
	defer s.mu.Unlock()
	if timedOut {
		if s.timedOut == nil {
			s.timedOut = map[string]bool{}
		}
		s.timedOut[server] = true
		return
	}
	if err == nil && (s.preferred == "" || s.timedOut[s.preferred]) && !s.timedOut[server] {
		s.preferred = server
	}
}

func queryDNS(ctx context.Context, clients []dnsprobe.Client, state *dnsResolverState, name string, typ dnsprobe.RRType) (dnsprobe.Message, error) {
	var last error
	for _, c := range state.order(clients) {
		m, e := c.Query(ctx, name, typ)
		if ctx.Err() == nil || e == nil {
			state.observe(c.Resolver, e)
		}
		if e == nil {
			return m, nil
		}
		last = e
		if ctx.Err() != nil {
			break
		}
	}
	if last == nil {
		last = errors.New("no DNS resolver")
	}
	return dnsprobe.Message{}, last
}
func baseDNSReport(t targetArg, tool catalog.ToolID) report.Target {
	return report.Target{ID: t.raw, Tool: tool, Address: effectiveAddress(t), Name: t.name, Host: t.host, Source: t.source, Verdict: catalog.Pass, Findings: []report.Finding{}, Errors: []report.Error{}, Observations: report.Observations{}}
}
func scanDNSSEC(ctx context.Context, t targetArg, o scanOptions) report.Target {
	start := time.Now()
	out := baseDNSReport(t, catalog.ToolDNSSECZone)
	labels := strings.Split(strings.TrimSuffix(strings.ToLower(t.name), "."), ".")
	if len(labels) > 8 {
		return dnsParseError(out, "DNS apex walk exceeds 8 labels", start)
	}
	clients, err := dnsClient(ctx, o)
	if err != nil {
		return dnsError(out, err, o.timeout, start)
	}
	resolverState := o.dnsState
	if resolverState == nil {
		resolverState = newDNSResolverState()
	}
	apex, inconclusive, err := findDNSApex(ctx, clients, resolverState, strings.Join(labels, "."))
	if err != nil {
		return dnsError(out, err, o.timeout, start)
	}
	if inconclusive {
		appendReportFindings(&out, dnschecks.Zone(dnsObservation{Apex: strings.Join(labels, "."), Inconclusive: true}), o.profile)
		out.DurationMS = time.Since(start).Milliseconds()
		setDNSVerdict(&out)
		return out
	}
	out.Name = apex
	out.Address = apex
	out.ID = discover.NameTargetID(catalog.SchemeDNSSEC, apex)
	keyMsg, e := queryDNS(ctx, clients, resolverState, apex, dnsprobe.TypeDNSKEY)
	if e != nil {
		return dnsError(out, e, o.timeout, start)
	}
	dsMsg, e := queryDNS(ctx, clients, resolverState, apex, dnsprobe.TypeDS)
	if e != nil {
		return dnsError(out, e, o.timeout, start)
	}
	obs := dnsObservation{Apex: apex, Keys: []dnsprobe.DNSKey{}, Delegations: []dnsprobe.DS{}}
	for _, rr := range keyMsg.Answers {
		if rr.Type == dnsprobe.TypeDNSKEY && rr.Class == 1 && strings.EqualFold(rr.Name, apex) {
			k, e := dnsprobe.ParseDNSKEY(rr.Data)
			if e != nil {
				return dnsError(out, e, o.timeout, start)
			}
			if k.Flags&dnsprobe.FlagZone == 0 {
				continue
			}
			if k.Flags&dnsprobe.FlagRevoke != 0 {
				obs.RevokedKeyTags = append(obs.RevokedKeyTags, k.KeyTag)
				continue
			}
			obs.Keys = append(obs.Keys, k)
		}
	}
	for _, rr := range dsMsg.Answers {
		if rr.Type == dnsprobe.TypeDS && rr.Class == 1 && strings.EqualFold(rr.Name, apex) {
			d, e := dnsprobe.ParseDS(rr.Data)
			if e != nil {
				return dnsError(out, e, o.timeout, start)
			}
			obs.Delegations = append(obs.Delegations, d)
		}
	}
	appendReportFindings(&out, dnschecks.Zone(obs), o.profile)
	out.DurationMS = time.Since(start).Milliseconds()
	setDNSVerdict(&out)
	return out
}
func scanDKIM(ctx context.Context, t targetArg, o scanOptions) report.Target {
	start := time.Now()
	out := baseDNSReport(t, catalog.ToolDKIMRecord)
	i := strings.Index(t.name, "._domainkey.")
	if i < 1 {
		return dnsError(out, errors.New("target must be SELECTOR._domainkey.DOMAIN"), o.timeout, start)
	}
	selector, domain := t.name[:i], t.name[i+len("._domainkey."):]
	clients, e := dnsClient(ctx, o)
	if e != nil {
		return dnsError(out, e, o.timeout, start)
	}
	resolverState := o.dnsState
	if resolverState == nil {
		resolverState = newDNSResolverState()
	}
	m, e := queryDNS(ctx, clients, resolverState, t.name, dnsprobe.TypeTXT)
	if e != nil {
		return dnsError(out, e, o.timeout, start)
	}
	obs := dkimObservation{Selector: selector, Domain: domain, Keys: []dkimprobe.Key{}}
	records, invalid, err := dkimTXTRecords(ctx, clients, resolverState, t.name, m)
	if err != nil {
		return dnsError(out, err, o.timeout, start)
	}
	obs.Invalid = invalid
	obs.Records = len(records)
	for _, rr := range records {
		stringsList, err := txtStrings(rr.Data)
		if err != nil {
			return dnsError(out, err, o.timeout, start)
		}
		raw := strings.Join(stringsList, "")
		rec, err := dkimprobe.ParseRecord(raw)
		if err != nil {
			if errors.Is(err, dkimprobe.ErrRecordCap) {
				return dnsError(out, err, o.timeout, start)
			}
			obs.Invalid = true
			continue
		}
		obs.SHA1 = obs.SHA1 || rec.AllowsHash(dkimprobe.HashSHA1)
		obs.Testing = obs.Testing || rec.HasFlag(dkimprobe.FlagTesting)
		if rec.Tags[dkimprobe.TagPublicKey] == "" {
			obs.Revoked = true
			continue
		}
		if key, err := rec.InspectKey(); err == nil {
			obs.Keys = append(obs.Keys, key)
		} else if rec.KeyType == dkimprobe.KeyUnknown {
			obs.Keys = append(obs.Keys, dkimprobe.Key{Type: dkimprobe.KeyUnknown})
		} else {
			obs.Invalid = true
		}
	}
	appendReportFindings(&out, dnschecks.DKIM(obs), o.profile)
	out.DurationMS = time.Since(start).Milliseconds()
	setDNSVerdict(&out)
	return out
}

func dkimTXTRecords(ctx context.Context, clients []dnsprobe.Client, state *dnsResolverState, original string, first dnsprobe.Message) ([]dnsprobe.RR, bool, error) {
	original, ok := normalizedDNSName(original)
	if !ok {
		return nil, true, nil
	}
	current := original
	visited := map[string]bool{current: true}
	hops := 0
	answersSeen := false
	m := first
	for query := 0; query <= 8; query++ {
		if query > 0 {
			var err error
			m, err = queryDNS(ctx, clients, state, current, dnsprobe.TypeTXT)
			if err != nil {
				return nil, false, err
			}
		}
		if len(m.Answers) > 0 {
			answersSeen = true
		}
		if dnsprobe.RCode(m.Flags&0x000f) == dnsprobe.RCodeNameError {
			return nil, answersSeen, nil
		}
		if len(m.Answers) == 0 {
			return nil, answersSeen, nil
		}
		alias := current
		followedCNAME := false
		followUp := false
		for {
			txt := make([]dnsprobe.RR, 0)
			cnames := make([]string, 0, 1)
			wrongClassTXT := false
			for _, rr := range m.Answers {
				if !strings.EqualFold(rr.Name, alias) {
					continue
				}
				switch rr.Type {
				case dnsprobe.TypeTXT:
					if rr.Class == 1 {
						txt = append(txt, rr)
					} else {
						wrongClassTXT = true
					}
				case dnsprobe.TypeCNAME:
					if rr.Class == 1 {
						cnames = append(cnames, rr.CNAME)
					}
				}
			}
			if len(txt) > 0 {
				if len(cnames) > 0 {
					return nil, true, nil
				}
				return txt, false, nil
			}
			if len(cnames) > 1 {
				return nil, true, nil
			}
			if len(cnames) == 1 {
				target, valid := normalizedDNSName(cnames[0])
				if !valid || visited[target] || hops >= 8 {
					return nil, true, nil
				}
				hops++
				visited[target] = true
				alias, current = target, target
				followedCNAME = true
				continue
			}
			if wrongClassTXT {
				return nil, true, nil
			}
			if followedCNAME {
				followUp = true
				break
			}
			return nil, true, nil
		}
		if !followUp || query == 8 {
			return nil, true, nil
		}
	}
	return nil, true, nil
}

func normalizedDNSName(name string) (string, bool) {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" {
		return "", false
	}
	if _, _, err := dnsprobe.BuildQuery(name, dnsprobe.TypeTXT); err != nil {
		return "", false
	}
	return name, true
}
func txtStrings(b []byte) ([]string, error) {
	if len(b) > dnsprobe.MaxMessage {
		return nil, fmt.Errorf("%w: TXT RDATA cap exceeded", dnsprobe.ErrCapExceeded)
	}
	var out []string
	for i := 0; i < len(b); {
		n := int(b[i])
		i++
		if n > len(b)-i {
			return nil, fmt.Errorf("%w: TXT segment exceeds RDLENGTH", ErrMalformedTXT)
		}
		out = append(out, string(b[i:i+n]))
		i += n
		if len(out) > 64 {
			return nil, fmt.Errorf("%w: TXT segment cap exceeded", dnsprobe.ErrCapExceeded)
		}
	}
	return out, nil
}
func dnsError(out report.Target, err error, timeout time.Duration, start time.Time) report.Target {
	code := codes.CodeProtocol
	if errors.Is(err, dnsprobe.ErrCapExceeded) {
		code = codes.CodeParseError
	}
	if errors.Is(err, context.DeadlineExceeded) {
		code = codes.CodeTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		code = codes.CodeTimeout
	}
	if errors.Is(err, dnsprobe.ErrResolverSERVFAIL) || errors.Is(err, dnsprobe.ErrResolverREFUSED) || errors.Is(err, dnsprobe.ErrResolverRCODE) || errors.Is(err, dnsprobe.ErrResolverConfigMalformed) {
		code = codes.CodeDNS
	}
	out.Errors = append(out.Errors, report.Error{Stage: codes.StageDNS, Code: code, Message: sanitize.Remote([]byte(fmt.Sprintf("DNS query failed: %v", err)), 256)})
	out.Verdict = catalog.Error
	out.DurationMS = time.Since(start).Milliseconds()
	return out
}

var ErrMalformedTXT = errors.New("malformed DNS TXT RDATA")

func findDNSApex(ctx context.Context, clients []dnsprobe.Client, state *dnsResolverState, name string) (string, bool, error) {
	current := strings.TrimSuffix(strings.ToLower(name), ".")
	for query := 0; query < 8; query++ {
		m, err := queryDNS(ctx, clients, state, current, dnsprobe.TypeSOA)
		if err != nil {
			return "", false, err
		}
		if dnsprobe.RCode(m.Flags&0x000f) == dnsprobe.RCodeNameError {
			return "", true, nil
		}
		for _, section := range [][]dnsprobe.RR{m.Answers, m.Authority} {
			for _, rr := range section {
				owner := strings.TrimSuffix(strings.ToLower(rr.Name), ".")
				if rr.Type == dnsprobe.TypeSOA && rr.Class == 1 && dnsNameAncestor(current, owner) {
					return owner, false, nil
				}
			}
		}
		labels := strings.Split(current, ".")
		if len(labels) <= 1 {
			return "", true, nil
		}
		current = strings.Join(labels[1:], ".")
	}
	return "", true, nil
}

func dnsNameAncestor(name, ancestor string) bool {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	ancestor = strings.TrimSuffix(strings.ToLower(ancestor), ".")
	if ancestor == "" || !strings.Contains(ancestor, ".") {
		return false
	}
	return name == ancestor || strings.HasSuffix(name, "."+ancestor)
}
func dnsParseError(out report.Target, message string, start time.Time) report.Target {
	out.Errors = append(out.Errors, report.Error{Stage: codes.StageDNS, Code: codes.CodeParseError, Message: message})
	out.Verdict = catalog.Error
	out.DurationMS = time.Since(start).Milliseconds()
	return out
}
func setDNSVerdict(t *report.Target) {
	for _, f := range t.Findings {
		if report.OutcomeSeverity(f.Outcome) > report.OutcomeSeverity(t.Verdict) {
			t.Verdict = f.Outcome
		}
	}
}
