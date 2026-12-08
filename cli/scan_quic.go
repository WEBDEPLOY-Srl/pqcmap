// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"net"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	quicchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/quic"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	quicprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/quic"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func init() { registerScanner(catalog.SchemeQUIC, 443, scanQUIC) }

func scanQUIC(ctx context.Context, target targetArg, options scanOptions) report.Target {
	started := time.Now()
	socket := options.quicSocket
	if socket == nil {
		socket = &net.Dialer{}
	}
	observation := quicprobe.Scan(ctx, quicprobe.Options{Address: effectiveAddress(target), SNI: target.sni, Timeout: options.timeout, MinInterval: options.interval, Socket: socket})
	out := report.Target{ID: target.raw, Tool: catalog.ToolQUIC, Address: effectiveAddress(target), Name: target.name, Host: target.host, Source: target.source, Verdict: catalog.Pass, Findings: []report.Finding{}, Errors: []report.Error{}, Observations: report.Observations{}}
	out.Observations.TLS = observation
	for _, capHit := range observation.CapHits {
		out.Errors = append(out.Errors, report.Error{Stage: codes.StageQUIC, Code: codes.CodeParseError, Message: "QUIC receive cap exceeded: " + string(capHit)})
	}
	if observation.ErrorCode != codes.CodeUnset && len(observation.CapHits) == 0 && observation.Baseline.Result != tlsprobe.Accepted {
		out.Errors = append(out.Errors, report.Error{Stage: codes.StageQUIC, Code: observation.ErrorCode, Message: "QUIC Initial observation was inconclusive"})
	}
	findings := catalog.RunChecks(catalog.ToolQUIC, catalog.Observations{
		catalog.ObservationTLS:  observation.Observation,
		catalog.ObservationQUIC: observation,
	})
	for i := range findings {
		if findings[i].Check == catalog.CheckTLSGroups {
			if findings[i].Observed == nil {
				findings[i].Observed = map[string]any{}
			}
			findings[i].Observed[string(catalog.EvidenceUnverified)] = true
		}
	}
	if len(observation.CapHits) > 0 || observation.Transport.Result == quicprobe.TransportVersionNegotiation {
		findings = quicchecks.Transport(observation)
	}
	if len(observation.CapHits) > 0 {
		out.Verdict = catalog.Error
	} else if observation.Baseline.Result != tlsprobe.Accepted {
		out.Verdict = catalog.Error
	} else {
		for _, probe := range observation.Inconclusive {
			out.Errors = append(out.Errors, report.Error{Stage: codes.StageQUIC, Code: defaultCode(probe.ErrorCode), Message: "QUIC TLS group probe was inconclusive"})
		}
	}
	appendReportFindings(&out, findings, options.profile)
	out.DurationMS = time.Since(started).Milliseconds()
	return out
}
