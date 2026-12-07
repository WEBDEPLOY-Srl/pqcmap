// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/starttls"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func init() {
	registerScanner(catalog.SchemePOP3, 110, scanPOP3)
}

func scanPOP3(ctx context.Context, target targetArg, options scanOptions) report.Target {
	return scanPreludeTarget(ctx, target, options, catalog.ToolPOP3STARTTLS, starttls.ScanPOP3)
}
