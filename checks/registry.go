// SPDX-License-Identifier: Apache-2.0
package checks

import (
	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	sshchecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/ssh"
	starttlschecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/starttls"
	tlschecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/tls"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/starttls"
	"github.com/WEBDEPLOY-Srl/pqgrade/probe/tlsprobe"
)

func init() {
	bindTLS := func(id catalog.CheckID, run func(tlsprobe.Observation) []catalog.Finding) {
		catalog.BindRunner(id, func(obs catalog.Observations) []catalog.Finding {
			value, ok := obs[catalog.ObservationTLS].(tlsprobe.Observation)
			if !ok {
				return nil
			}
			return run(value)
		})
	}
	bindSSH := func(id catalog.CheckID, run func(sshprobe.Observation) []catalog.Finding) {
		catalog.BindRunner(id, func(obs catalog.Observations) []catalog.Finding {
			value, ok := obs[catalog.ObservationSSH].(sshprobe.Observation)
			if !ok {
				return nil
			}
			return run(value)
		})
	}
	bindTLS(catalog.CheckTLSGroups, tlschecks.Groups)
	bindTLS(catalog.CheckTLSVersions, tlschecks.Versions)
	bindTLS(catalog.CheckTLSCertificate, tlschecks.Certificate)
	bindSSH(catalog.CheckSSHKEX, sshchecks.KEX)
	bindSSH(catalog.CheckSSHHostkeys, sshchecks.HostKeys)
	bindSSH(catalog.CheckSSHVersion, sshchecks.Version)
	catalog.BindRunner(catalog.CheckSTARTTLSOffered, func(obs catalog.Observations) []catalog.Finding {
		value, ok := obs[catalog.ObservationSTARTTLS].(starttls.Observation)
		if !ok {
			return nil
		}
		return starttlschecks.Offered(value)
	})
}
