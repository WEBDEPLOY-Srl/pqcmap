// SPDX-License-Identifier: Apache-2.0
package tlsprobe

import (
	"context"
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/WEBDEPLOY-Srl/pqgrade/internal/sanitize"
)

type Result string

const (
	Accepted     Result = "accepted"
	Rejected     Result = "rejected"
	Inconclusive Result = "inconclusive"
)

type Group struct {
	Name   string      `json:"name"`
	ID     tls.CurveID `json:"-"`
	Hybrid bool        `json:"-"`
}

var Groups = []Group{
	{"X25519MLKEM768", tls.X25519MLKEM768, true}, {"SecP256r1MLKEM768", tls.SecP256r1MLKEM768, true},
	{"SecP384r1MLKEM1024", tls.SecP384r1MLKEM1024, true}, {"MLKEM1024", tls.MLKEM1024, true},
	{"X25519", tls.X25519, false}, {"P-256", tls.CurveP256, false}, {"P-384", tls.CurveP384, false}, {"P-521", tls.CurveP521, false},
}

type Probe struct {
	Offered       string `json:"offered,omitempty"`
	Result        Result `json:"result,omitempty"`
	SelectedGroup string `json:"selectedGroup,omitempty"`
	Alert         string `json:"alert,omitempty"`
	ErrorCode     string `json:"errorCode,omitempty"`
}
type Baseline struct {
	Result            Result `json:"result"`
	Version           string `json:"version,omitempty"`
	SelectedGroup     string `json:"selectedGroup,omitempty"`
	CipherSuite       string `json:"cipherSuite,omitempty"`
	HelloRetryRequest bool   `json:"helloRetryRequest"`
}
type Leaf struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	KeyAlgorithm       string    `json:"keyAlgorithm"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	NotAfter           time.Time `json:"notAfter"`
	SHA256             string    `json:"sha256"`
}
type Observation struct {
	Baseline                Baseline `json:"baseline"`
	Probes                  []Probe  `json:"probes"`
	TLS12                   *Probe   `json:"tls12,omitempty"`
	Classification          string   `json:"classification,omitempty"`
	Leaf                    *Leaf    `json:"leaf,omitempty"`
	ChainKeyAlgorithms      []string `json:"chainKeyAlgorithms,omitempty"`
	VerifiedWithSystemRoots bool     `json:"verifiedWithSystemRoots"`
	HybridAccepted          []string `json:"hybridsAcceptedAlone"`
	ClassicalAccepted       []string `json:"classicalAcceptedAlone"`
	Rejected                []string `json:"rejectedAlone"`
	Inconclusive            []Probe  `json:"inconclusive,omitempty"`
	ErrorCode               string   `json:"errorCode,omitempty"`
}
type Options struct {
	Address, SNI         string
	Timeout, MinInterval time.Duration
	Resolver             *net.Resolver
}
type handshake struct {
	state            tls.ConnectionState
	err              error
	errorCode, alert string
	verified         bool
	chain            []string
}

func Scan(ctx context.Context, opt Options) Observation {
	if opt.Timeout <= 0 {
		opt.Timeout = 10 * time.Second
	}
	if opt.MinInterval < 0 {
		opt.MinInterval = 0
	}
	if opt.SNI == "" {
		opt.SNI = defaultServerName(opt.Address)
	}
	last := time.Time{}
	do := func(min, max uint16, groups []Group) handshake {
		if !last.IsZero() && opt.MinInterval > 0 {
			wait := time.Until(last.Add(opt.MinInterval))
			if wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
					return handshake{err: ctx.Err(), errorCode: "protocol"}
				}
			}
		}
		last = time.Now()
		return connect(ctx, opt, min, max, groups)
	}
	out := Observation{Probes: []Probe{}, HybridAccepted: []string{}, ClassicalAccepted: []string{}, Rejected: []string{}, ChainKeyAlgorithms: []string{}}
	// Explicitly include every implemented group, including MLKEM1024, which is
	// implemented by Go but not enabled in its ordinary default preference set.
	b := do(tls.VersionTLS12, tls.VersionTLS13, Groups)
	if b.err != nil {
		out.Baseline = Baseline{Result: Inconclusive}
		out.ErrorCode = b.errorCode
		return out
	}
	versionName := strings.TrimPrefix(tls.VersionName(b.state.Version), "TLS ")
	out.Baseline = Baseline{Result: Accepted, Version: versionName, SelectedGroup: groupName(b.state.CurveID), CipherSuite: tls.CipherSuiteName(b.state.CipherSuite), HelloRetryRequest: b.state.HelloRetryRequest}
	out.VerifiedWithSystemRoots = b.verified
	if len(b.state.PeerCertificates) > 0 {
		c := b.state.PeerCertificates[0]
		fingerprint := sha256.Sum256(c.Raw)
		out.Leaf = &Leaf{Subject: safe(c.Subject.String(), 256), Issuer: safe(c.Issuer.String(), 256), KeyAlgorithm: keyAlgorithm(c), SignatureAlgorithm: c.SignatureAlgorithm.String(), NotAfter: c.NotAfter, SHA256: fmt.Sprintf("%x", fingerprint)}
	}
	for _, c := range b.chain {
		out.ChainKeyAlgorithms = append(out.ChainKeyAlgorithms, c)
	}
	switch {
	case out.Baseline.SelectedGroup == "X25519MLKEM768" || out.Baseline.SelectedGroup == "SecP256r1MLKEM768" || out.Baseline.SelectedGroup == "SecP384r1MLKEM1024":
		out.Classification = "HYBRID_CONFIRMED"
	case out.Baseline.SelectedGroup == "MLKEM1024":
		out.Classification = "PQC_ONLY"
	case isClassicalName(out.Baseline.SelectedGroup):
		out.Classification = "CLASSICAL_ONLY"
	default:
		out.Classification = "UNKNOWN"
	}
	for _, g := range Groups {
		r := do(tls.VersionTLS12, tls.VersionTLS13, []Group{g})
		p := Probe{Offered: g.Name}
		if r.err == nil && r.state.CurveID == g.ID {
			p.Result = Accepted
			p.SelectedGroup = g.Name
			if g.Hybrid {
				out.HybridAccepted = append(out.HybridAccepted, g.Name)
			} else {
				out.ClassicalAccepted = append(out.ClassicalAccepted, g.Name)
			}
		} else if r.err != nil && isExplicitRejection(r.err, false) {
			p.Result = Rejected
			p.Alert = safe(r.alert, 128)
			out.Rejected = append(out.Rejected, g.Name)
		} else {
			p.Result = Inconclusive
			p.ErrorCode = r.errorCode
			if p.ErrorCode == "" {
				p.ErrorCode = "protocol"
			}
			out.Inconclusive = append(out.Inconclusive, p)
		}
		out.Probes = append(out.Probes, p)
	}
	v := do(tls.VersionTLS12, tls.VersionTLS12, nil)
	if v.err == nil {
		out.TLS12 = &Probe{Offered: "TLS 1.2", Result: Accepted}
	} else if isExplicitRejection(v.err, true) {
		out.TLS12 = &Probe{Offered: "TLS 1.2", Result: Rejected, Alert: safe(v.alert, 128)}
	} else {
		out.TLS12 = &Probe{Offered: "TLS 1.2", Result: Inconclusive, ErrorCode: v.errorCode}
		if out.TLS12.ErrorCode == "" {
			out.TLS12.ErrorCode = "protocol"
		}
	}
	return out
}

func connect(ctx context.Context, opt Options, min, max uint16, groups []Group) handshake {
	dialCtx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	d := net.Dialer{Resolver: opt.Resolver}
	raw, err := d.DialContext(dialCtx, "tcp", opt.Address)
	if err != nil {
		return handshake{err: err, errorCode: classifyNetError(err)}
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(opt.Timeout))
	var ids []tls.CurveID
	for _, g := range groups {
		ids = append(ids, g.ID)
	}
	// InsecureSkipVerify is required because this probe records TLS posture, including self-signed endpoints; chain verification is performed explicitly after the handshake.
	cfg := &tls.Config{ServerName: opt.SNI, MinVersion: min, MaxVersion: max, CurvePreferences: ids, InsecureSkipVerify: true}
	if max == tls.VersionTLS12 {
		cfg.CipherSuites = tls12CipherSuites()
	}
	c := tls.Client(raw, cfg)
	err = c.HandshakeContext(dialCtx)
	if err != nil {
		alert, _ := remoteAlert(err)
		return handshake{state: c.ConnectionState(), err: err, alert: alert, errorCode: classifyTLSError(err, alert)}
	}
	st := c.ConnectionState()
	verified := false
	var chain []string
	if len(st.PeerCertificates) > 0 {
		roots, e := x509.SystemCertPool()
		if e != nil || roots == nil {
			roots = x509.NewCertPool()
		}
		inter := x509.NewCertPool()
		for _, cert := range st.PeerCertificates[1:] {
			inter.AddCert(cert)
			chain = append(chain, keyAlgorithm(cert))
		}
		_, e = st.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: opt.SNI, Roots: roots, Intermediates: inter})
		verified = e == nil
	}
	return handshake{state: st, verified: verified, chain: chain}
}
func isExplicitRejection(err error, version bool) bool {
	alert, ok := remoteAlert(err)
	if !ok {
		return false
	}
	if version {
		return alert == "protocol version not supported" || alert == "handshake failure"
	}
	return alert == "handshake failure" || alert == "insufficient security level"
}

func remoteAlert(err error) (string, bool) {
	var opErr *net.OpError
	if !errors.As(err, &opErr) || opErr.Op != "remote error" || opErr.Err == nil {
		return "", false
	}
	text := strings.TrimPrefix(opErr.Err.Error(), "tls: ")
	return text, true
}

func defaultServerName(address string) string {
	host, _, err := net.SplitHostPort(address)
	if err == nil {
		return host
	}
	return address
}

func tls12CipherSuites() []uint16 {
	seen := make(map[uint16]bool)
	var ids []uint16
	for _, suites := range [][]*tls.CipherSuite{tls.CipherSuites(), tls.InsecureCipherSuites()} {
		for _, suite := range suites {
			if !seen[suite.ID] {
				seen[suite.ID] = true
				ids = append(ids, suite.ID)
			}
		}
	}
	return ids
}
func classifyNetError(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "dns"
	}
	var op *net.OpError
	if errors.As(err, &op) {
		if strings.Contains(strings.ToLower(op.Err.Error()), "refused") {
			return "connect_refused"
		}
	}
	return "protocol"
}
func classifyTLSError(err error, alert string) string {
	if alert != "" {
		if strings.Contains(alert, "unrecognized name") {
			return "sni_rejected"
		}
		return "tls_alert"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "protocol"
}
func groupName(id tls.CurveID) string {
	for _, g := range Groups {
		if g.ID == id {
			return g.Name
		}
	}
	return fmt.Sprintf("unknown-%d", id)
}
func isClassicalName(s string) bool { return s == "X25519" || strings.HasPrefix(s, "P-") }
func safe(s string, n int) string   { return sanitize.Remote([]byte(s), n) }
func keyAlgorithm(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA-%d", k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	case *dsa.PublicKey:
		return "DSA"
	case *mldsa.PublicKey:
		return k.Parameters().String()
	default:
		return fmt.Sprintf("%T", c.PublicKey)
	}
}
