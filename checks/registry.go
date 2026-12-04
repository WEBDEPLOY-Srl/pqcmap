// SPDX-License-Identifier: Apache-2.0
package checks

import (
	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	sshchecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/ssh"
	tlschecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/tls"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/tlsprobe"
)

func init() {
	bindTLS := func(id catalog.CheckID, run func(tlsprobe.Observation) []catalog.Finding) {
		catalog.BindRunner(id, func(obs catalog.Observations) []catalog.Finding {
			value, ok := obs["tls"].(tlsprobe.Observation)
			if !ok {
				return nil
			}
			return run(value)
		})
	}
	bindSSH := func(id catalog.CheckID, run func(sshprobe.Observation) []catalog.Finding) {
		catalog.BindRunner(id, func(obs catalog.Observations) []catalog.Finding {
			value, ok := obs["ssh"].(sshprobe.Observation)
			if !ok {
				return nil
			}
			return run(value)
		})
	}
	bindTLS("tls.groups", tlschecks.Groups)
	bindTLS("tls.versions", tlschecks.Versions)
	bindTLS("tls.certificate", tlschecks.Certificate)
	bindSSH("ssh.kex", sshchecks.KEX)
	bindSSH("ssh.hostkeys", sshchecks.HostKeys)
	bindSSH("ssh.version", sshchecks.Version)
}
