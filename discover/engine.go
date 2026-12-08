// SPDX-License-Identifier: Apache-2.0

package discover

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover/names"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover/software"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

// Defaults of the engine caps.
const (
	DefaultMaxNames   = 20
	DefaultMaxTargets = 256
	maxFiles          = 500
	maxSocketTargets  = 20
	defaultWorkers    = 8
)

// DefaultSkipPorts are inventoried but not connected to unless --sniff-all is
// given: MySQL grading is opt-in, and the remaining services have no probe.
var DefaultSkipPorts = []int{3306, 6379, 11211, 27017, 9090, 9100, 3100, 12345}

// portHints label well-known ports that no catalog tool declares. A hint is
// a label only and never identifies a service.
var (
	tcpPortHints = map[int]string{
		25: string(catalog.SchemeSMTP), 110: string(report.IdentifiedPOP3), 143: string(catalog.SchemeIMAP), 389: string(catalog.SchemeLDAP), 587: "submission",
		2019: "caddy-admin", 3100: "loki", 3306: string(catalog.PortHintMySQL), 5432: string(catalog.PortHintPostgreSQL), 6379: "redis", 9090: "prometheus",
		9100: "node-exporter", 11211: "memcached", 12345: "alloy", 27017: "mongodb",
	}
	udpPortHints = map[int]string{
		53: string(catalog.TransportDNS), 443: string(catalog.TLSServiceTunnelQUIC), 500: string(catalog.ProtocolIPsecIKE), 1194: string(catalog.ProtocolOpenVPN),
		4500: string(catalog.ProtocolIPsecIKE), 51820: "wireguard",
	}
)

const wireGuardPort = 51820

// Options configure one discovery run.
type Options struct {
	Privilege Privilege
	Files     FileAccess
	// Sockets lists the host's listening sockets; nil means ProcSockets.
	Sockets func(proc string) ([]RawSocket, []report.Unchecked, error)
	// LocalAddrs lists the host's interface addresses; nil means InterfaceAddrs.
	LocalAddrs func() ([]netip.Addr, error)
	// Sniffer identifies local services; nil disables identification.
	Sniffer *Sniffer
	// NewSniffer returns the sniffer for one remote host (--from-nmap).
	NewSniffer func() *Sniffer
	Workers    int
	Names      []names.Name
	SniffAll   bool
	SkipPorts  []int
	MaxNames   int
	MaxTargets int
	AllowRoots []string
	Tools      []catalog.Tool
	// Schemes are the target schemes with a registered scanner.
	Schemes  map[catalog.Scheme]bool
	Hostname string
}

// Candidate is one target the caller turns into a scan target.
type Candidate struct {
	ID     string
	Scheme catalog.Scheme
	SNI    string
	Dial   string
	Path   string
	Tool   catalog.ToolID
	Source report.TargetSource
	Host   *string
}

// Result is the outcome of one discovery run.
type Result struct {
	Privilege   report.Privilege
	Inventory   *report.Inventory
	Unchecked   []report.Unchecked
	Coverage    report.Coverage
	Candidates  []Candidate
	Notices     []string
	DNSZones    []string
	MailDomains []string
}

// ParseNameFlag parses a --name value: a DNS name with an optional port.
func ParseNameFlag(raw string) (names.Name, error) {
	host, port := raw, names.HTTPSPort
	if h, p, err := net.SplitHostPort(raw); err == nil {
		n, err := strconv.Atoi(p)
		if err != nil || n < 1 || n > 65535 {
			return names.Name{}, fmt.Errorf("invalid --name %q: port must be in 1..65535", raw)
		}
		host, port = h, n
	}
	clean, ok := names.Clean(host)
	if !ok {
		return names.Name{}, fmt.Errorf("invalid --name %q: not a DNS name", raw)
	}
	if port == CaddyAdminPort {
		return names.Name{}, fmt.Errorf("port 2019 (Caddy admin API) is never probed")
	}
	return names.Name{Name: clean, Port: port, Source: report.NameSourceFlag}, nil
}

// TargetID renders a network target id as parseTarget does.
func TargetID(scheme catalog.Scheme, host string, port int) string {
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, strconv.Itoa(port)))
}

// NameTargetID renders a target whose authority has no port.
func NameTargetID(scheme catalog.Scheme, name string) string {
	return fmt.Sprintf("%s://%s", scheme, name)
}

// DNSZoneCandidates normalizes, deduplicates, sorts, and caps one DNS zone list.
func DNSZoneCandidates(rawNames []string) ([]string, int) {
	set := map[string]bool{}
	for _, raw := range rawNames {
		if clean, ok := names.Clean(raw); ok && strings.Contains(clean, ".") {
			set[clean] = true
		}
	}
	zones := make([]string, 0, len(set))
	for zone := range set {
		zones = append(zones, zone)
	}
	sort.Strings(zones)
	omitted := 0
	if len(zones) > 32 {
		omitted = len(zones) - 32
		zones = zones[:32]
	}
	return zones, omitted
}

// AuditTargetID renders a local audit target id: audit://<tool><path>.
func AuditTargetID(tool catalog.ToolID, path string) string {
	return strings.TrimSuffix(string(catalog.SchemeAuditPrefix), ":") + "://" + string(tool) + path
}

func (o *Options) defaults() {
	if o.Privilege == nil {
		o.Privilege = SystemPrivilege{}
	}
	if o.Files == nil {
		o.Files = WalkAccess{}
	}
	if o.Sockets == nil {
		o.Sockets = ProcSockets
	}
	if o.LocalAddrs == nil {
		o.LocalAddrs = defaultLocalAddrs
	}
	if o.Tools == nil {
		o.Tools = catalog.Default.Tools
	}
	if o.Workers < 1 {
		o.Workers = defaultWorkers
	}
	if o.MaxNames < 1 {
		o.MaxNames = DefaultMaxNames
	}
	if o.MaxTargets < 1 {
		o.MaxTargets = DefaultMaxTargets
	}
}

func (o *Options) skipped(port int) bool {
	if o.SniffAll {
		return false
	}
	for _, p := range DefaultSkipPorts {
		if p == port {
			return true
		}
	}
	for _, p := range o.SkipPorts {
		if p == port {
			return true
		}
	}
	return false
}

// nameKey identifies one name on one port.
type nameKey struct {
	port int
	name string
}

// nameSet keeps at most max names per port in insertion order. Duplicates
// are found through a map keyed by (port, name); distinct names past the cap
// are counted per port as omitted.
type nameSet struct {
	max     int
	byPort  map[int][]names.Name
	seen    map[nameKey]bool
	omitted map[int]int
	sources []report.NameSource
	all     map[string]bool
}

func newNameSet(max int) *nameSet {
	return &nameSet{max: max, byPort: map[int][]names.Name{}, seen: map[nameKey]bool{}, omitted: map[int]int{}, all: map[string]bool{}}
}

func (s *nameSet) add(n names.Name) {
	k := nameKey{n.Port, n.Name}
	if s.seen[k] {
		return
	}
	s.seen[k] = true
	s.all[n.Name] = true
	found := false
	for _, src := range s.sources {
		found = found || src == n.Source
	}
	if !found {
		s.sources = append(s.sources, n.Source)
	}
	if len(s.byPort[n.Port]) >= s.max {
		s.omitted[n.Port]++
		return
	}
	s.byPort[n.Port] = append(s.byPort[n.Port], n)
}

func (s *nameSet) inventory() report.Names {
	order := []report.NameSource{report.NameSourceFlag, report.NameSourceCaddyfile, report.NameSourceCaddyJSON, report.NameSourceNginx, report.NameSourcePostfix, report.NameSourceCertificateSANs, report.NameSourceHostname}
	out := report.Names{Count: len(s.all)}
	for _, o := range order {
		for _, src := range s.sources {
			if src == o {
				out.Sources = append(out.Sources, o)
			}
		}
	}
	return out
}

type sniffJob struct {
	idx   int
	dial  string
	sni   string
	hint  string
	tools []catalog.Tool
	s     *Sniffer
}

// runSniffs identifies the jobs with a bounded worker pool; each sniffer
// paces its own connections.
func runSniffs(ctx context.Context, jobs []sniffJob, workers int) map[int]SniffResult {
	out := make(map[int]SniffResult, len(jobs))
	var mu sync.Mutex
	ch := make(chan sniffJob)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range ch {
				r := j.s.SniffWithTools(ctx, j.dial, j.sni, j.hint, j.tools)
				mu.Lock()
				out[j.idx] = r
				mu.Unlock()
			}
		}()
	}
	for _, j := range jobs {
		ch <- j
	}
	close(ch)
	wg.Wait()
	return out
}

type socketKey struct {
	proto report.SocketProto
	addr  netip.Addr
	port  int
	netns string
}

func sortSockets(raw []RawSocket) []RawSocket {
	seen := map[socketKey]bool{}
	var out []RawSocket
	for _, s := range raw {
		k := socketKey{s.Proto, s.Addr, s.Port, s.NetNS}
		if !seen[k] {
			seen[k] = true
			out = append(out, s)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if (a.NetNS == string(NetNSHost)) != (b.NetNS == string(NetNSHost)) {
			return a.NetNS == string(NetNSHost)
		}
		if a.NetNS != b.NetNS {
			return a.NetNS < b.NetNS
		}
		if a.Proto != b.Proto {
			return a.Proto == report.SocketTCP
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Addr.Is4() != b.Addr.Is4() {
			return a.Addr.Is4()
		}
		return a.Addr.Less(b.Addr)
	})
	return out
}

func (o *Options) portHint(proto report.SocketProto, port int) *string {
	for _, tool := range o.Tools {
		for _, h := range tool.Detection.Ports {
			if h.Port == port && string(h.Proto) == string(proto) && h.Hint != "" {
				hint := sanitize.Remote([]byte(h.Hint), maxHint)
				return &hint
			}
		}
	}
	table := tcpPortHints
	if proto == report.SocketUDP {
		table = udpPortHints
	}
	if h, ok := table[port]; ok {
		return &h
	}
	return nil
}

// targetBuilder collects candidates without duplicate ids and remembers which
// socket each belongs to.
type targetBuilder struct {
	list    []Candidate
	ids     map[string]int
	sockets map[string][]int
}

func newTargetBuilder() *targetBuilder {
	return &targetBuilder{ids: map[string]int{}, sockets: map[string][]int{}}
}

func (b *targetBuilder) add(c Candidate, socket int) {
	if socket >= 0 {
		b.sockets[c.ID] = append(b.sockets[c.ID], socket)
	}
	if _, ok := b.ids[c.ID]; ok {
		return
	}
	b.ids[c.ID] = len(b.list)
	b.list = append(b.list, c)
}

type socketProbeGateResult struct {
	identified report.SocketIdentified
	reason     report.UncheckedReason
	detail     string
}

func socketProbeGate(opt Options, socket RawSocket, assigned map[netip.Addr]bool, addrsKnown bool) *socketProbeGateResult {
	switch {
	case socket.Port == CaddyAdminPort:
		return &socketProbeGateResult{report.IdentifiedExcluded, report.UncheckedNoTool, CaddyAdminDetail}
	case opt.skipped(socket.Port) && !mysqlPassiveIdentification(opt, socket.Port):
		return &socketProbeGateResult{report.IdentifiedSkipped, report.UncheckedNoTool, "on the skip list; pass --sniff-all to probe"}
	case socket.NetNS != string(NetNSHost):
		return &socketProbeGateResult{report.IdentifiedUnknown, report.UncheckedUnreachable, "bound in network namespace " + socket.NetNS + "; not probed from the host namespace"}
	case socket.Addr.Unmap().IsLinkLocalUnicast():
		return &socketProbeGateResult{report.IdentifiedUnknown, report.UncheckedUnreachable, "link-local address; not probed"}
	case !localBind(socket.Addr, assigned) && !addrsKnown:
		return &socketProbeGateResult{report.IdentifiedUnknown, report.UncheckedUnreachable, "interface addresses unavailable; not probed"}
	case !localBind(socket.Addr, assigned):
		return &socketProbeGateResult{report.IdentifiedUnknown, report.UncheckedUnreachable, "bound address is not assigned to this host; not probed"}
	default:
		return nil
	}
}

func mysqlPassiveIdentification(opt Options, port int) bool {
	if port != 3306 || opt.SniffAll {
		return false
	}
	for _, skipped := range opt.SkipPorts {
		if skipped == port {
			return false
		}
	}
	tools := opt.Tools
	if len(tools) == 0 {
		tools = catalog.Default.Tools
	}
	tool, ok := catalog.NetworkToolForPortHint(tools, port, catalog.NetworkTCP)
	return ok && tool.ID == catalog.ToolMySQLTLS
}

func appendSocketProbeGate(perSocket [][]report.Unchecked, index int, subject string, gate *socketProbeGateResult) {
	if gate != nil {
		perSocket[index] = append(perSocket[index], NewUnchecked(report.UncheckedKindSocket, subject, gate.reason, gate.detail))
	}
}

func registeredUDPTool(opt Options, port int) (catalog.Tool, bool) {
	tool, ok := catalog.NetworkToolForPortHint(opt.Tools, port, catalog.NetworkUDP)
	if !ok || !opt.Schemes[tool.Detection.Scheme] {
		return catalog.Tool{}, false
	}
	return tool, true
}

func addUDPToolCandidates(tb *targetBuilder, opt Options, socket RawSocket, inventory *report.Socket, host *string, index int, resolvedNames []string) bool {
	tool, ok := registeredUDPTool(opt, socket.Port)
	if !ok {
		return false
	}
	scheme := tool.Detection.Scheme
	if tool.ID == catalog.ToolQUIC {
		inventory.Identified = report.IdentifiedQUIC
	} else {
		inventory.Identified = report.IdentifiedUnknown
	}
	if len(resolvedNames) == 0 {
		resolvedNames = []string{localKeyHost(opt.Hostname)}
	}
	for _, name := range resolvedNames {
		tb.add(Candidate{ID: TargetID(scheme, name, socket.Port), Scheme: scheme, SNI: name, Dial: DialAddress(socket.Addr, socket.Port), Source: report.TargetSourceDiscovery, Host: host}, index)
	}
	return true
}

func addUDPToolCandidate(tb *targetBuilder, opt Options, socket RawSocket, inventory *report.Socket, host *string, index int) bool {
	return addUDPToolCandidates(tb, opt, socket, inventory, host, index, nil)
}

// capTargets keeps the first max candidates and reports the rest.
func (b *targetBuilder) capTargets(max int, log *runLog) []Candidate {
	if len(b.list) <= max {
		return b.list
	}
	network, audits := 0, 0
	for _, c := range b.list[max:] {
		if c.Path != "" {
			audits++
		} else {
			network++
		}
	}
	if network > 0 {
		log.add(NewUnchecked(report.UncheckedKindSocket, string(truncatedSubjectTargets), report.UncheckedTruncated, omittedDetail(network)+"; raise --max-targets"))
	}
	if audits > 0 {
		log.add(NewUnchecked(report.UncheckedKindFile, string(truncatedSubjectTargets), report.UncheckedTruncated, omittedDetail(audits)+"; raise --max-targets"))
	}
	return b.list[:max]
}

func unsupportedPlatform(opt Options) Result {
	cov := &coverageBuilder{schemes: opt.Schemes}
	for _, s := range localSources {
		cov.skip(s, catalog.CoverageUnsupportedPlatform)
	}
	return Result{
		Privilege: Tier(opt.Privilege),
		Unchecked: []report.Unchecked{NewUnchecked(report.UncheckedKindPlatform, runtime.GOOS, report.UncheckedUnsupportedPlatform, "discovery reads /proc and uses the Linux path walk; use scan with explicit targets")},
		Coverage:  cov.build(),
	}
}

// Local discovers what the host itself listens on and which configuration
// and package data it has, identifies TCP services and builds candidates.
func Local(ctx context.Context, opt Options) Result {
	opt.defaults()
	if runtime.GOOS != "linux" {
		return unsupportedPlatform(opt)
	}
	log := &runLog{}
	isRoot := opt.Privilege.EUID() == 0
	rec := &recorder{fa: opt.Files, extra: opt.AllowRoots, root: isRoot, log: log}
	cov := &coverageBuilder{schemes: opt.Schemes}
	proc := opt.Privilege.ProcRoot()
	inv := &report.Inventory{Hostname: sanitize.Remote([]byte(opt.Hostname), maxName), Platform: runtime.GOOS + "/" + runtime.GOARCH}
	var hostLabel *string
	if inv.Hostname != "" {
		h := inv.Hostname
		hostLabel = &h
	}

	raw, notes, err := opt.Sockets(proc)
	if err != nil {
		log.notice("listening sockets: %v", err)
	} else {
		cov.examine(catalog.SourceProcNetTCP)
		cov.examine(catalog.SourceProcNetUDP)
	}
	var socketNotes []report.Unchecked
	socketNotes = append(socketNotes, notes...)
	var processes map[uint64]string
	if isRoot {
		var pmNotes []report.Unchecked
		var pmErr error
		processes, pmNotes, pmErr = ProcessMap(proc)
		socketNotes = append(socketNotes, pmNotes...)
		if pmErr != nil {
			log.notice("process map incomplete: %v", pmErr)
		}
		cov.examine(catalog.SourceProcessMap)
		extra, nsNotes, nsErr := NamespaceSockets(proc)
		if nsErr != nil {
			log.notice("network namespace enumeration incomplete: %v", nsErr)
		}
		raw = append(raw, extra...)
		socketNotes = append(socketNotes, nsNotes...)
		cov.examine(catalog.SourceNetNS)
	} else {
		cov.skip(catalog.SourceProcessMap, catalog.CoverageRootRequired)
		cov.skip(catalog.SourceNetNS, catalog.CoverageRootRequired)
	}
	sockets := sortSockets(raw)
	if len(sockets) > MaxSockets {
		socketNotes = append(socketNotes, NewUnchecked(report.UncheckedKindSocket, string(truncatedSubjectSockets), report.UncheckedTruncated, omittedDetail(len(sockets)-MaxSockets)))
		sockets = sockets[:MaxSockets]
	}

	ns := newNameSet(opt.MaxNames)
	var dnsZones, mailDomains []string
	zoneInputs := make([]string, 0)
	mailSet := map[string]bool{}
	addZone := func(raw string) {
		zoneInputs = append(zoneInputs, raw)
	}
	addMailDomain := func(raw string) {
		if clean, ok := names.Clean(raw); ok && strings.Contains(clean, ".") {
			mailSet[clean] = true
			zoneInputs = append(zoneInputs, clean)
		}
	}
	for _, n := range opt.Names {
		ns.add(n)
		addZone(n.Name)
	}
	var nameNotes []report.Unchecked
	addSource := func(src catalog.CoverageSource, res names.Result) {
		cov.source(src, res.Read)
		if res.OmittedImports > 0 {
			nameNotes = append(nameNotes, NewUnchecked(report.UncheckedKindFile, names.CaddyfilePath, report.UncheckedTruncated, omittedDetail(res.OmittedImports)+" import directives"))
		}
		if res.OmittedNames > 0 {
			path := names.CaddyfilePath
			switch src {
			case catalog.SourceCaddyJSON:
				path = names.CaddyJSONGlob
			case catalog.SourceNginx:
				path = names.NginxFiles[0]
			case catalog.SourcePostfix:
				path = names.PostfixMainCF
			}
			nameNotes = append(nameNotes, NewUnchecked(report.UncheckedKindFile, path, report.UncheckedTruncated, omittedDetail(res.OmittedNames)+" name candidates"))
		}
		for _, n := range res.Names {
			ns.add(n)
			switch src {
			case catalog.SourceCaddyfile, catalog.SourceCaddyJSON, catalog.SourceNginx, catalog.SourcePostfix:
				addZone(n.Name)
			}
		}
		for _, domain := range res.MailDomains {
			addMailDomain(domain)
		}
		for _, w := range res.Wildcards {
			nameNotes = append(nameNotes, NewUnchecked(report.UncheckedKindName, w, report.UncheckedTLSNameUnknown, "wildcard"))
		}
	}
	addSource(catalog.SourceCaddyfile, names.Caddyfile(rec.reading(catalog.SourceCaddyfile)))
	addSource(catalog.SourceCaddyJSON, names.CaddyJSON(rec.reading(catalog.SourceCaddyJSON), isRoot))
	addSource(catalog.SourceNginx, names.Nginx(rec.reading(catalog.SourceNginx)))
	addSource(catalog.SourcePostfix, names.Postfix(rec.reading(catalog.SourcePostfix)))
	if opt.Schemes[catalog.SchemeDNSSEC] {
		hostNames := names.Hostname(rec.reading(catalog.SourceHostname))
		cov.source(catalog.SourceHostname, hostNames.Read)
		for _, n := range hostNames.Names {
			addZone(n.Name)
		}
	}
	rec.reading("")

	assigned := map[netip.Addr]bool{}
	addrsKnown := true
	if addrs, err := opt.LocalAddrs(); err != nil {
		// A sandbox or seccomp filter can deny the interface listing; the run
		// degrades to probing only loopback and any-address listeners.
		addrsKnown = false
		log.notice("interface addresses unavailable (%v); only loopback and any-address listeners are probed", err)
	} else {
		for _, a := range addrs {
			assigned[a.Unmap()] = true
		}
	}

	tb := newTargetBuilder()
	invSockets := make([]report.Socket, len(sockets))
	var jobs []sniffJob
	perSocket := make([][]report.Unchecked, len(sockets))
	for i, s := range sockets {
		sock := report.Socket{Proto: s.Proto, Bind: s.Addr.String(), Port: s.Port, Scope: Scope(s.Addr), UID: s.UID, NetNS: s.NetNS, Hint: opt.portHint(s.Proto, s.Port), Identified: report.IdentifiedUnknown}
		if name, ok := processes[s.Inode]; ok && s.Inode != 0 {
			n := name
			sock.Process = &n
		}
		subject := SocketSubject(s.Proto, s.Addr, s.Port)
		switch {
		case s.Proto == report.SocketUDP:
			if s.Port == CaddyAdminPort {
				gate := socketProbeGate(opt, s, assigned, addrsKnown)
				sock.Identified = gate.identified
				appendSocketProbeGate(perSocket, i, subject, gate)
				break
			}
			if _, ok := registeredUDPTool(opt, s.Port); !ok {
				sock.Identified = report.IdentifiedSkipped
				hint := ""
				if sock.Hint != nil {
					hint = *sock.Hint
				}
				perSocket[i] = append(perSocket[i], NewUnchecked(report.UncheckedKindUDP, subject, report.UncheckedUDPNotProbeable, hint))
				break
			}
			gate := socketProbeGate(opt, s, assigned, addrsKnown)
			if gate != nil {
				sock.Identified = gate.identified
				appendSocketProbeGate(perSocket, i, subject, gate)
				break
			}
			resolvedNames := make([]string, 0, len(ns.byPort[s.Port]))
			for _, name := range ns.byPort[s.Port] {
				resolvedNames = append(resolvedNames, name.Name)
			}
			addUDPToolCandidates(tb, opt, s, &sock, hostLabel, i, resolvedNames)
		case opt.Sniffer == nil:
			if gate := socketProbeGate(opt, s, assigned, addrsKnown); gate != nil {
				sock.Identified = gate.identified
				appendSocketProbeGate(perSocket, i, subject, gate)
			}
		default:
			if gate := socketProbeGate(opt, s, assigned, addrsKnown); gate != nil {
				sock.Identified = gate.identified
				appendSocketProbeGate(perSocket, i, subject, gate)
			} else {
				sni := ""
				if list := ns.byPort[s.Port]; len(list) > 0 {
					sni = list[0].Name
				}
				hint := ""
				if sock.Hint != nil {
					hint = *sock.Hint
				}
				jobs = append(jobs, sniffJob{idx: i, dial: DialAddress(s.Addr, s.Port), sni: sni, hint: hint, tools: opt.Tools, s: opt.Sniffer})
			}
		}
		invSockets[i] = sock
	}
	results := map[int]SniffResult{}
	if len(jobs) > 0 {
		cov.examine(catalog.SourceSniffTCP)
		results = runSniffs(ctx, jobs, opt.Workers)
	} else if opt.Sniffer != nil {
		cov.examine(catalog.SourceSniffTCP)
	}

	hostnameRead := false
	hostnameTried := false
	sansUsed := false
	for i, s := range sockets {
		r, ok := results[i]
		if !ok {
			continue
		}
		sock := &invSockets[i]
		sock.Identified = r.Identified
		sock.BannerPrefix = r.BannerPrefix
		subject := SocketSubject(s.Proto, s.Addr, s.Port)
		dial := DialAddress(s.Addr, s.Port)
		switch r.Identified {
		case report.IdentifiedTLS:
			list := ns.byPort[s.Port]
			if len(list) == 0 && len(r.SANs) > 0 {
				sansUsed = true
				for _, n := range names.FromSANs(r.SANs, s.Port) {
					ns.add(n)
				}
				list = ns.byPort[s.Port]
			}
			if len(list) == 0 && s.Port == names.HTTPSPort && !hostnameTried {
				hostnameTried = true
				hres := names.Hostname(rec.reading(catalog.SourceHostname))
				rec.reading("")
				hostnameRead = hres.Read
				for _, n := range hres.Names {
					ns.add(n)
				}
				list = ns.byPort[s.Port]
			}
			if len(list) == 0 {
				detail := "pass --name"
				if r.SNIRequired {
					detail = "server requires SNI; pass --name"
				}
				perSocket[i] = append(perSocket[i], NewUnchecked(report.UncheckedKindSocket, subject, report.UncheckedTLSNameUnknown, detail))
				continue
			}
			if omitted := ns.omitted[s.Port]; omitted > 0 {
				perSocket[i] = append(perSocket[i], NewUnchecked(report.UncheckedKindName, subject, report.UncheckedTruncated, omittedDetail(omitted)))
			}
			for _, n := range list {
				tb.add(Candidate{ID: TargetID(catalog.SchemeTLS, n.Name, s.Port), Scheme: catalog.SchemeTLS, SNI: n.Name, Dial: dial, Source: report.TargetSourceDiscovery, Host: hostLabel}, i)
			}
		case report.IdentifiedSSH:
			tb.add(Candidate{ID: TargetID(catalog.SchemeSSH, localKeyHost(opt.Hostname), s.Port), Scheme: catalog.SchemeSSH, Dial: dial, Source: report.TargetSourceDiscovery, Host: hostLabel}, i)
		case report.IdentifiedSMTP, report.IdentifiedIMAP, report.IdentifiedPOP3, report.IdentifiedLDAP, report.IdentifiedPostgreSQL, report.IdentifiedMySQL:
			scheme := r.Scheme
			if scheme == catalog.SchemeUnset {
				switch r.Identified {
				case report.IdentifiedSMTP:
					scheme = catalog.SchemeSMTP
				case report.IdentifiedIMAP:
					scheme = catalog.SchemeIMAP
				case report.IdentifiedPOP3:
					scheme = catalog.SchemePOP3
				case report.IdentifiedLDAP:
					scheme = catalog.SchemeLDAP
				case report.IdentifiedPostgreSQL:
					scheme = catalog.SchemePGSQL
				case report.IdentifiedMySQL:
					scheme = catalog.SchemeMySQL
				}
			}
			if r.Identified == report.IdentifiedMySQL && opt.skipped(s.Port) {
				perSocket[i] = append(perSocket[i], NewUnchecked(report.UncheckedKindSocket, subject, report.UncheckedNoTool, "MySQL grading is skipped by default; pass --sniff-all or scan an explicit mysql:// target"))
				continue
			}
			if !opt.Schemes[scheme] {
				perSocket[i] = append(perSocket[i], NewUnchecked(report.UncheckedKindSocket, subject, report.UncheckedNoTool, string(r.Identified)+"; no tool is registered for it"))
				continue
			}
			name, sni := localKeyHost(opt.Hostname), ""
			if list := ns.byPort[s.Port]; len(list) > 0 {
				name, sni = list[0].Name, list[0].Name
			}
			tb.add(Candidate{ID: TargetID(scheme, name, s.Port), Scheme: scheme, SNI: sni, Dial: dial, Source: report.TargetSourceDiscovery, Host: hostLabel}, i)
		default:
			if u, ok := r.Reason.Unchecked(); ok {
				detail := r.Detail
				if r.BannerPrefix != "" {
					detail = joinDetail("banner "+r.BannerPrefix, detail)
				}
				perSocket[i] = append(perSocket[i], NewUnchecked(report.UncheckedKindSocket, subject, u, detail))
			}
		}
	}
	if sansUsed {
		cov.examine(catalog.SourceCertificateSANs)
	}
	if hostnameTried {
		cov.source(catalog.SourceHostname, hostnameRead)
	}

	files, audited := auditFiles(&opt, rec, cov, isRoot, tb, hostLabel)
	inv.Files = files
	if len(inv.Files) > maxFiles {
		log.add(NewUnchecked(report.UncheckedKindFile, string(truncatedSubjectFiles), report.UncheckedTruncated, omittedDetail(len(inv.Files)-maxFiles)))
		inv.Files = inv.Files[:maxFiles]
	}
	if !isRoot {
		for _, s := range rootOnlySources {
			cov.skip(s, catalog.CoverageRootRequired)
		}
	}

	inv.Software = inventorySoftware(&opt, rec, cov, log)
	for _, s := range localSources {
		if rec.oversize[s] {
			cov.parseError(s)
		}
	}

	candidates := tb.capTargets(opt.MaxTargets, log)
	if opt.Schemes[catalog.SchemeDNSSEC] {
		zoneNames, omitted := DNSZoneCandidates(zoneInputs)
		if omitted > 0 {
			nameNotes = append(nameNotes, NewUnchecked(report.UncheckedKindName, "DNSSEC zone candidates", report.UncheckedTruncated, omittedDetail(omitted)))
		}
		for _, name := range zoneNames {
			if len(candidates) >= opt.MaxTargets {
				nameNotes = append(nameNotes, NewUnchecked(report.UncheckedKindName, "DNSSEC zone candidates", report.UncheckedTruncated, "--max-targets reached"))
				break
			}
			candidates = append(candidates, Candidate{ID: NameTargetID(catalog.SchemeDNSSEC, name), Scheme: catalog.SchemeDNSSEC, Source: report.TargetSourceDiscovery})
		}
		dnsZones = append([]string(nil), zoneNames...)
	}
	mailDomains = make([]string, 0, len(mailSet))
	for domain := range mailSet {
		mailDomains = append(mailDomains, domain)
	}
	sort.Strings(mailDomains)
	kept := map[string]bool{}
	for _, c := range candidates {
		kept[c.ID] = true
	}
	for id, idxs := range tb.sockets {
		if !kept[id] {
			continue
		}
		for _, i := range idxs {
			if len(invSockets[i].Targets) < maxSocketTargets {
				invSockets[i].Targets = append(invSockets[i].Targets, id)
			}
		}
	}
	for i := range invSockets {
		sort.Strings(invSockets[i].Targets)
	}
	inv.Sockets = invSockets
	inv.Names = ns.inventory()

	unchecked := append([]report.Unchecked{}, socketNotes...)
	for i := range sockets {
		for _, u := range perSocket[i] {
			if audited[catalog.ToolWireGuardConfig] && u.Reason == report.UncheckedUDPNotProbeable && sockets[i].Port == wireGuardPort {
				continue
			}
			unchecked = append(unchecked, u)
		}
	}
	unchecked = append(unchecked, nameNotes...)
	unchecked = append(unchecked, log.unchecked...)
	return Result{
		Privilege:   Tier(opt.Privilege),
		Inventory:   inv,
		Unchecked:   CapUnchecked(unchecked),
		Coverage:    cov.build(),
		Candidates:  candidates,
		Notices:     log.notices,
		DNSZones:    dnsZones,
		MailDomains: mailDomains,
	}
}

// localKeyHost names a non-TLS local target with the host's own name, so the
// IPv4 and IPv6 listeners of one daemon become one target.
func localKeyHost(hostName string) string {
	if clean, ok := names.Clean(hostName); ok {
		return clean
	}
	return localhostName
}

// localBind reports whether a host-namespace socket may be dialled: its bind
// is the any-address, a loopback address or an address assigned to one of
// the host's interfaces. Anything else (IP_FREEBIND, ip_nonlocal_bind) would
// make the tool connect to a remote party chosen by whoever opened it.
func localBind(addr netip.Addr, assigned map[netip.Addr]bool) bool {
	a := addr.Unmap()
	return a.IsUnspecified() || a.IsLoopback() || assigned[a]
}

// defaultLocalAddrs is the LocalAddrs used when Options leaves it nil. The
// discover tests replace it with a function that fails, so every test that
// reaches the dial-target logic injects LocalAddrs and stays hermetic.
var defaultLocalAddrs = InterfaceAddrs

// InterfaceAddrs returns the addresses assigned to the host's interfaces.
func InterfaceAddrs() ([]netip.Addr, error) {
	raw, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(raw))
	for _, a := range raw {
		if p, err := netip.ParsePrefix(a.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out, nil
}

const localhostName = "localhost"

// auditFiles finds the configuration files of local audit tools, inventories
// them and adds audit candidates for tools with a registered scanner.
func auditFiles(opt *Options, rec *recorder, cov *coverageBuilder, isRoot bool, tb *targetBuilder, host *string) ([]report.File, map[catalog.ToolID]bool) {
	var files []report.File
	audited := map[catalog.ToolID]bool{}
	for _, tool := range opt.Tools {
		globs := append([]string{}, tool.Detection.ConfigFiles...)
		if isRoot {
			globs = append(globs, tool.Detection.RootOnly...)
		} else {
			for _, g := range tool.Detection.RootOnly {
				if src, ok := sourceForGlob(tool.ID, g); ok {
					cov.skip(src, catalog.CoverageRootRequired)
				}
			}
		}
		for _, g := range globs {
			read := false
			for _, m := range rec.Glob(g, tool.Detection.Roots) {
				f, resolved := rec.open(m, tool.Detection.Roots)
				readable := f != nil
				if f != nil {
					_ = f.Close()
					read = true
				}
				file := report.File{Path: sanitize.Remote([]byte(m), maxPathBytes), Tool: tool.ID, Readable: readable}
				if resolved != "" && resolved != m {
					file.Resolved = sanitize.Remote([]byte(resolved), maxPathBytes)
				}
				files = append(files, file)
				scheme := catalog.AuditScheme(tool.ID)
				if readable && opt.Schemes[scheme] {
					audited[tool.ID] = true
					tb.add(Candidate{ID: AuditTargetID(tool.ID, m), Scheme: scheme, Dial: m, Path: m, Tool: tool.ID, Source: report.TargetSourceDiscovery, Host: host}, -1)
				}
			}
			if src, ok := sourceForGlob(tool.ID, g); ok {
				cov.source(src, read)
			}
		}
	}
	return files, audited
}

func inventorySoftware(opt *Options, rec *recorder, cov *coverageBuilder, log *runLog) []report.Software {
	wanted := map[string]bool{}
	var ordered []string
	for _, tool := range opt.Tools {
		for _, p := range tool.Detection.Packages {
			if !wanted[p] {
				wanted[p] = true
				ordered = append(ordered, p)
			}
		}
	}
	dpkg, dpkgPresent, truncated := software.DPKG(rec.reading(catalog.SourceDPKG), wanted)
	pacman, pacmanPresent := software.Pacman(rec.reading(catalog.SourcePacman), ordered)
	rec.reading("")
	cov.source(catalog.SourceDPKG, dpkgPresent)
	cov.source(catalog.SourcePacman, pacmanPresent)
	if truncated {
		log.add(NewUnchecked(report.UncheckedKindPackage, software.DPKGStatus, report.UncheckedTruncated, "larger than 64 MiB"))
	}
	if !dpkgPresent && !pacmanPresent {
		log.add(NewUnchecked(report.UncheckedKindPackage, "package manager", report.UncheckedUnsupportedPackageManager, "no dpkg or pacman database found"))
	}
	out := append(dpkg, pacman...)
	if len(out) > software.MaxPackages {
		out = out[:software.MaxPackages]
	}
	return out
}

// RemoteInterval raises a --min-interval below the 1 s floor for remote
// hosts; raised reports whether the operator's value was changed.
func RemoteInterval(flag time.Duration) (interval time.Duration, raised bool) {
	if flag < RemoteMinInterval {
		return RemoteMinInterval, true
	}
	return flag, false
}

// Remote identifies the open TCP ports of an nmap file with pqcmap's own
// sniff and builds candidates; it performs no local discovery.
func Remote(ctx context.Context, scan *NmapScan, opt Options) Result {
	opt.defaults()
	cov := &coverageBuilder{schemes: opt.Schemes}
	cov.examine(catalog.SourceNmapXML)
	cov.examine(catalog.SourceSniffTCP)
	cov.examine(catalog.SourceCertificateSANs)
	for _, s := range localSources {
		cov.skip(s, catalog.CoverageDisabledByFlag)
	}
	log := &runLog{}
	type portRef struct {
		host int
		port NmapPort
	}
	var refs []portRef
	var jobs []sniffJob
	perPort := map[int][]report.Unchecked{}
	perHost := make([]hostNames, len(scan.Hosts))
	for hi, h := range scan.Hosts {
		perHost[hi] = newHostNames(h, opt.Names)
		var s *Sniffer
		for _, p := range h.Ports {
			idx := len(refs)
			refs = append(refs, portRef{hi, p})
			proto := p.Protocol
			if proto == "" {
				proto = NmapTCP
			}
			socketProto := report.SocketTCP
			if proto == NmapUDP {
				socketProto = report.SocketUDP
			}
			subject := SocketSubject(socketProto, h.Addr, p.Port)
			switch {
			case p.Port == CaddyAdminPort:
				perPort[idx] = append(perPort[idx], NewUnchecked(report.UncheckedKindSocket, subject, report.UncheckedNoTool, CaddyAdminDetail))
			case proto == NmapUDP:
				if _, ok := registeredUDPTool(opt, p.Port); !ok {
					perPort[idx] = append(perPort[idx], NewUnchecked(report.UncheckedKindUDP, subject, report.UncheckedUDPNotProbeable, p.Hint))
				} else if opt.skipped(p.Port) {
					perPort[idx] = append(perPort[idx], NewUnchecked(report.UncheckedKindUDP, subject, report.UncheckedNoTool, joinDetail("on the skip list; pass --sniff-all to probe", p.Hint)))
				}
			case opt.skipped(p.Port) && !mysqlPassiveIdentification(opt, p.Port):
				perPort[idx] = append(perPort[idx], NewUnchecked(report.UncheckedKindSocket, subject, report.UncheckedNoTool, joinDetail("on the skip list; pass --sniff-all to probe", p.Hint)))
			default:
				if s == nil {
					if opt.NewSniffer != nil {
						s = opt.NewSniffer()
					} else {
						s = &Sniffer{Dialer: &net.Dialer{}}
					}
				}
				sni := ""
				if list := perHost[hi].forPort(p.Port); len(list) > 0 {
					sni = list[0]
				}
				jobs = append(jobs, sniffJob{idx: idx, dial: netip.AddrPortFrom(h.Addr, uint16(p.Port)).String(), sni: sni, hint: p.Hint, tools: opt.Tools, s: s})
			}
		}
	}
	results := runSniffs(ctx, jobs, opt.Workers)
	tb := newTargetBuilder()
	for idx, ref := range refs {
		if ref.port.Protocol == NmapUDP {
			tool, ok := registeredUDPTool(opt, ref.port.Port)
			if !ok {
				continue
			}
			h := scan.Hosts[ref.host]
			label, keyName := h.Label, h.Addr.String()
			host := &label
			if len(h.Names) > 0 {
				keyName = h.Names[0]
			}
			names := perHost[ref.host].forPort(ref.port.Port)
			if len(names) == 0 {
				names = []string{keyName}
			}
			dial := netip.AddrPortFrom(h.Addr, uint16(ref.port.Port)).String()
			for _, name := range names {
				tb.add(Candidate{ID: TargetID(tool.Detection.Scheme, name, ref.port.Port), Scheme: tool.Detection.Scheme, SNI: name, Dial: dial, Source: report.TargetSourceNmap, Host: host}, -1)
			}
			continue
		}
		r, ok := results[idx]
		if !ok {
			continue
		}
		h := scan.Hosts[ref.host]
		port := ref.port.Port
		subject := SocketSubject(report.SocketTCP, h.Addr, port)
		dial := netip.AddrPortFrom(h.Addr, uint16(port)).String()
		label := h.Label
		host := &label
		keyName := h.Addr.String()
		if len(h.Names) > 0 {
			keyName = h.Names[0]
		}
		switch r.Identified {
		case report.IdentifiedTLS:
			list := perHost[ref.host].forPort(port)
			if len(list) == 0 {
				list = r.SANs
			}
			if len(list) == 0 {
				detail := "pass --name"
				if r.SNIRequired {
					detail = "server requires SNI; pass --name"
				}
				perPort[idx] = append(perPort[idx], NewUnchecked(report.UncheckedKindSocket, subject, report.UncheckedTLSNameUnknown, joinDetail(detail, ref.port.Hint)))
				continue
			}
			if len(list) > opt.MaxNames {
				perPort[idx] = append(perPort[idx], NewUnchecked(report.UncheckedKindName, subject, report.UncheckedTruncated, omittedDetail(len(list)-opt.MaxNames)))
				list = list[:opt.MaxNames]
			}
			for _, n := range list {
				tb.add(Candidate{ID: TargetID(catalog.SchemeTLS, n, port), Scheme: catalog.SchemeTLS, SNI: n, Dial: dial, Source: report.TargetSourceNmap, Host: host}, -1)
			}
		case report.IdentifiedSSH:
			tb.add(Candidate{ID: TargetID(catalog.SchemeSSH, keyName, port), Scheme: catalog.SchemeSSH, Dial: dial, Source: report.TargetSourceNmap, Host: host}, -1)
		case report.IdentifiedSMTP, report.IdentifiedIMAP, report.IdentifiedPOP3, report.IdentifiedLDAP, report.IdentifiedPostgreSQL, report.IdentifiedMySQL:
			scheme := r.Scheme
			if scheme == catalog.SchemeUnset {
				switch r.Identified {
				case report.IdentifiedSMTP:
					scheme = catalog.SchemeSMTP
				case report.IdentifiedIMAP:
					scheme = catalog.SchemeIMAP
				case report.IdentifiedPOP3:
					scheme = catalog.SchemePOP3
				case report.IdentifiedLDAP:
					scheme = catalog.SchemeLDAP
				case report.IdentifiedPostgreSQL:
					scheme = catalog.SchemePGSQL
				case report.IdentifiedMySQL:
					scheme = catalog.SchemeMySQL
				}
			}
			if r.Identified == report.IdentifiedMySQL && opt.skipped(port) {
				perPort[idx] = append(perPort[idx], NewUnchecked(report.UncheckedKindSocket, subject, report.UncheckedNoTool, joinDetail("MySQL grading is skipped by default; pass --sniff-all or scan an explicit mysql:// target", ref.port.Hint)))
				continue
			}
			if !opt.Schemes[scheme] {
				perPort[idx] = append(perPort[idx], NewUnchecked(report.UncheckedKindSocket, subject, report.UncheckedNoTool, joinDetail(string(r.Identified)+"; no tool is registered for it", ref.port.Hint)))
				continue
			}
			sni := ""
			if list := perHost[ref.host].forPort(port); len(list) > 0 {
				sni = list[0]
			}
			tb.add(Candidate{ID: TargetID(scheme, keyName, port), Scheme: scheme, SNI: sni, Dial: dial, Source: report.TargetSourceNmap, Host: host}, -1)
		default:
			if u, ok := r.Reason.Unchecked(); ok {
				detail := r.Detail
				if r.BannerPrefix != "" {
					detail = joinDetail("banner "+r.BannerPrefix, detail)
				}
				perPort[idx] = append(perPort[idx], NewUnchecked(report.UncheckedKindSocket, subject, u, joinDetail(detail, ref.port.Hint)))
			}
		}
	}
	candidates := tb.capTargets(opt.MaxTargets, log)
	unchecked := append([]report.Unchecked{}, scan.Unchecked...)
	for idx := range refs {
		unchecked = append(unchecked, perPort[idx]...)
	}
	unchecked = append(unchecked, log.unchecked...)
	return Result{
		Privilege:  Tier(opt.Privilege),
		Unchecked:  CapUnchecked(unchecked),
		Coverage:   cov.build(),
		Candidates: candidates,
		Notices:    log.notices,
	}
}

// hostNames holds one remote host's SNI candidates, computed once per host:
// its user hostnames, then PTR names, then the --name values that attach to
// a port (a --name without a port attaches to 443 only, as in local mode).
type hostNames struct {
	base   []string
	seen   map[string]bool
	byPort map[int][]string
}

func newHostNames(h NmapHost, flags []names.Name) hostNames {
	hn := hostNames{seen: map[string]bool{}, byPort: map[int][]string{}}
	for _, n := range h.Names {
		if !hn.seen[n] {
			hn.seen[n] = true
			hn.base = append(hn.base, n)
		}
	}
	for _, f := range flags {
		if hn.seen[f.Name] {
			continue
		}
		dup := false
		for _, have := range hn.byPort[f.Port] {
			dup = dup || have == f.Name
		}
		if !dup {
			hn.byPort[f.Port] = append(hn.byPort[f.Port], f.Name)
		}
	}
	return hn
}

// forPort returns the candidates for one port without copying the host's
// list unless --name values attach to that port.
func (hn hostNames) forPort(port int) []string {
	extra := hn.byPort[port]
	if len(extra) == 0 {
		return hn.base
	}
	return append(append(make([]string, 0, len(hn.base)+len(extra)), hn.base...), extra...)
}
