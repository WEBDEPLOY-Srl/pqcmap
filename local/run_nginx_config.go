// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/nginxconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func init() { registerTLSConfParser(tlsconf.SoftwareNginx, nginxconfig.ParseWithSectionState) }
func RunNginxConfig(ctx context.Context, opt Options) Result {
	return runTLSConf(ctx, opt, catalog.ToolNginxConfig, tlsconf.SoftwareNginx, nginxconfig.ParseWithSectionState)
}
