// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/openvpnconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func init() {
	registerRunner(catalog.ToolOpenVPNConfig, RunOpenVPNConfig)
	registerTLSConfParser(tlsconf.SoftwareOpenVPN, openvpnconfig.ParseWithState)
}

func RunOpenVPNConfig(_ context.Context, opt Options) Result {
	return runTLSConf(context.Background(), opt, catalog.ToolOpenVPNConfig, tlsconf.SoftwareOpenVPN, openvpnconfig.ParseWithState)
}
