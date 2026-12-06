// SPDX-License-Identifier: Apache-2.0
package checks

import (
	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	caddychecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/caddy"
	gnupgchecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/gnupg"
	sshchecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/ssh"
	sshdchecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/sshdconfig"
	starttlschecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/starttls"
	tlschecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/tls"
	wireguardchecks "github.com/WEBDEPLOY-Srl/pqgrade/checks/wireguard"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/caddyfile"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/gnupg"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/sshdconfig"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/wireguard"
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
	bindLocal(catalog.CheckSSHDConfig, sshdchecks.Config)
	bindLocal(catalog.CheckWireGuardPSK, wireguardchecks.PSK)
	bindLocal(catalog.CheckCaddyTLS, caddychecks.TLS)
	bindLocal(catalog.CheckGnuPGKeys, gnupgchecks.Keys)
}

// bindLocal binds a local audit check to its typed observation under the
// local key.
func bindLocal[T sshdconfig.Observation | wireguard.Summary | caddyfile.Config | gnupg.Listing](id catalog.CheckID, run func(T) []catalog.Finding) {
	catalog.BindRunner(id, func(obs catalog.Observations) []catalog.Finding {
		value, ok := obs[catalog.ObservationLocal].(T)
		if !ok {
			return nil
		}
		return run(value)
	})
}
