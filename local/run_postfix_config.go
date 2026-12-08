// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	"github.com/WEBDEPLOY-Srl/pqcmap/discover/software"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/postfixconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
)

const (
	postfixMainConfigPath   = "/etc/postfix/main.cf"
	postfixMasterConfigPath = "/etc/postfix/master.cf"
)

func init() {
	registerRunner(catalog.ToolPostfixConfig, RunPostfixConfig)
	registerTLSConfParser(tlsconf.SoftwarePostfix, postfixconfig.ParseWithState)
}

func RunPostfixConfig(ctx context.Context, opt Options) Result {
	return runTLSConfWithSetup(opt, catalog.ToolPostfixConfig, tlsconf.SoftwarePostfix, postfixconfig.ParseWithState, postfixParserSetup)
}

func postfixParserSetup(a *auditor, entry string, raw []byte, budget *configBudget, _ configParser) (configParser, error) {
	if entry != postfixMainConfigPath {
		return nil, errPostfixEntryUnsupported
	}
	if budget.files >= 128 {
		return nil, errConfigFileWork
	}
	remaining := int64((1 << 20) - budget.bytes)
	if remaining <= 0 {
		return nil, errConfigByteWork
	}
	master, ok, reason := a.readConfigInclude(postfixMasterConfigPath, remaining)
	if !ok {
		if reason == discover.ReasonTruncated {
			return nil, errConfigByteWork
		}
		return nil, errPostfixMasterUnavailable
	}
	budget.files++
	budget.bytes += len(master)
	if budget.bytes > 1<<20 {
		return nil, errConfigByteWork
	}
	budget.rawFiles[postfixMasterConfigPath] = master
	budget.seen[postfixMasterConfigPath] = true
	env := postfixEnvironment(a.opt.Files)
	return func(data []byte, _, _ string) (tlsconf.Observation, []tlsconf.Include, error) {
		return postfixconfig.ParseWithMasterEnvironment(data, master, env)
	}, nil
}

// Package names read from the dpkg and pacman databases.
const (
	pkgPostfix     = string(tlsconf.SoftwarePostfix)
	pkgLibSSL3     = "libssl3"
	pkgLibSSL3T64  = "libssl3t64"
	pkgOpenSSLTool = "openssl"
)

// postfixEnvironment reads the installed Postfix and linked OpenSSL releases
// from the dpkg or pacman database (best effort, no command runs). OpenSSL
// comes from the libssl package, the library Postfix links, and only falls
// back to the openssl package; the lowest of several records is used. A
// release that is not found stays unknown, which withholds hybrid groups.
func postfixEnvironment(files discover.FileAccess) tlsconf.PostfixEnvironment {
	op := packageOpener{files: files}
	pkgs, _, _ := software.DPKG(op, map[string]bool{pkgPostfix: true, pkgLibSSL3: true, pkgLibSSL3T64: true, pkgOpenSSLTool: true})
	if len(pkgs) == 0 {
		pkgs, _ = software.Pacman(op, []string{pkgPostfix, pkgOpenSSLTool})
	}
	versions := map[string]tlsconf.PostfixVersion{}
	for _, p := range pkgs {
		v, ok := tlsconf.ParsePostfixVersion(p.Version)
		if !ok {
			continue
		}
		name := p.Package
		if old, seen := versions[name]; !seen || v.Before(old) {
			versions[name] = v
		}
	}
	env := tlsconf.PostfixEnvironment{Postfix: versions[pkgPostfix]}
	for _, group := range [][]string{{pkgLibSSL3, pkgLibSSL3T64}, {pkgOpenSSLTool}} {
		for _, name := range group {
			if v, ok := versions[name]; ok && (!env.OpenSSL.Known || v.Before(env.OpenSSL)) {
				env.OpenSSL = v
			}
		}
		if env.OpenSSL.Known {
			break
		}
	}
	return env
}
