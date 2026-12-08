// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover/software"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/dovecotconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

func init() {
	registerRunner(catalog.ToolDovecotConfig, RunDovecotConfig)
	registerTLSConfParser(tlsconf.SoftwareDovecot, dovecotconfig.ParseWithState)
}

func RunDovecotConfig(ctx context.Context, opt Options) Result {
	return runTLSConf(ctx, opt, catalog.ToolDovecotConfig, tlsconf.SoftwareDovecot, dovecotconfig.ParserFor(dovecotVersion(opt.Files)))
}

// dovecotVersion reads the installed Dovecot release from the dpkg
// (dovecot-core) or pacman (dovecot) database. Detection is best effort; an
// unknown release is graded under the weaker protocol-default basis.
func dovecotVersion(files discover.FileAccess) tlsconf.DovecotVersion {
	op := packageOpener{files: files}
	pkgs, _, _ := software.DPKG(op, map[string]bool{string(catalog.PackageDovecotCore): true})
	if len(pkgs) == 0 {
		pkgs, _ = software.Pacman(op, []string{string(catalog.PackageDovecot)})
	}
	for _, p := range pkgs {
		if v, ok := tlsconf.ParseDovecotVersion(p.Version); ok {
			return v
		}
	}
	return tlsconf.DovecotVersion{}
}
