// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/opensslcnf"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func init() { registerTLSConfParser(tlsconf.SoftwareOpenSSL, opensslcnf.ParseWithSystemDefault) }
func RunOpenSSLCNF(ctx context.Context, opt Options) Result {
	return runTLSConf(ctx, opt, catalog.ToolOpenSSLCNF, tlsconf.SoftwareOpenSSL, opensslcnf.ParseWithSystemDefault)
}
