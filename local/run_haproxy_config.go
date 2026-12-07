// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/haproxyconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func init() { registerTLSConfParser(tlsconf.SoftwareHAProxy, haproxyconfig.ParseWithSectionState) }
func RunHAProxyConfig(ctx context.Context, opt Options) Result {
	return runTLSConf(ctx, opt, catalog.ToolHAProxyConfig, tlsconf.SoftwareHAProxy, haproxyconfig.ParseWithSectionState)
}
