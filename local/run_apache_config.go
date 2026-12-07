// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/apacheconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func init() { registerTLSConfParser(tlsconf.SoftwareApache, apacheconfig.ParseWithSectionState) }
func RunApacheConfig(ctx context.Context, opt Options) Result {
	return runTLSConf(ctx, opt, catalog.ToolApacheConfig, tlsconf.SoftwareApache, apacheconfig.ParseWithSectionState)
}
