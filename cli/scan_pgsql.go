// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/starttls"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func init() {
	registerScanner(catalog.SchemePGSQL, 5432, scanPGSQL)
}

func scanPGSQL(ctx context.Context, target targetArg, options scanOptions) report.Target {
	return scanPreludeTarget(ctx, target, options, catalog.ToolPGSQLTLS, starttls.ScanPGSQL)
}
