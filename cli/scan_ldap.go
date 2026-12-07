// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"context"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/starttls"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func init() {
	registerScanner(catalog.SchemeLDAP, 389, scanLDAP)
}

func scanLDAP(ctx context.Context, target targetArg, options scanOptions) report.Target {
	return scanPreludeTarget(ctx, target, options, catalog.ToolLDAPSTARTTLS, starttls.ScanLDAP)
}
