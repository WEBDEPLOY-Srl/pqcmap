// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/starttls"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func scanPreludeTarget(ctx context.Context, target targetArg, options scanOptions, tool catalog.ToolID, scan func(context.Context, starttls.Options) starttls.Observation) report.Target {
	started := time.Now()
	address := effectiveAddress(target)
	result := scan(ctx, starttls.Options{Address: address, SNI: target.sni, Timeout: options.timeout, MinInterval: options.interval})
	output := report.Target{ID: target.raw, Tool: tool, Address: address, Name: target.name, Host: target.host, Source: target.source, Verdict: catalog.Pass, Findings: []report.Finding{}, Errors: []report.Error{}, Observations: report.Observations{}}
	observations := catalog.Observations{catalog.ObservationSTARTTLS: result}
	if result.TLS != nil {
		output.Observations.STARTTLS = report.NewIMAPStartTLSObservation(result.Greeting, result.Capabilities, result.Offered, result.TLS)
		output.Observations.TLS = *result.TLS
		if result.Outcome == starttls.OfferYes && result.TLS.Baseline.Result == tlsprobe.Accepted {
			observations[catalog.ObservationTLS] = *result.TLS
			for _, probe := range result.TLS.Inconclusive {
				output.Errors = append(output.Errors, report.Error{Stage: codes.StageTLSGroup, Code: defaultCode(probe.ErrorCode), Message: "TLS group probe was inconclusive"})
			}
			if result.TLS.TLS12 != nil && result.TLS.TLS12.Result == tlsprobe.Inconclusive {
				output.Errors = append(output.Errors, report.Error{Stage: codes.StageTLS12, Code: defaultCode(result.TLS.TLS12.ErrorCode), Message: "TLS 1.2 probe was inconclusive"})
			}
		}
	}
	if result.ErrorCode != codes.CodeUnset {
		stage := result.ErrorStage
		if stage == codes.StageUnset {
			stage = codes.StagePrelude
		}
		output.Errors = append(output.Errors, report.Error{Stage: stage, Code: result.ErrorCode, Message: "protocol prelude or TLS baseline was inconclusive"})
	}
	appendReportFindings(&output, catalog.RunChecks(tool, observations), options.profile)
	if (result.Outcome == starttls.OfferInconclusive || result.ErrorStage == codes.StagePrelude) && report.OutcomeSeverity(catalog.Error) > report.OutcomeSeverity(output.Verdict) {
		output.Verdict = catalog.Error
	}
	output.DurationMS = time.Since(started).Milliseconds()
	return output
}
