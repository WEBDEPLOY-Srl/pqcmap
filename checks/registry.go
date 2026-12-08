// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	caddychecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/caddy"
	dnschecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/dns"
	gnupgchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/gnupg"
	openvpnchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/openvpn"
	quicchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/quic"
	sshchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/ssh"
	sshdchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/sshdconfig"
	starttlschecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/starttls"
	tlschecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/tls"
	tlsconfchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/tlsconf"
	wireguardchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/wireguard"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/caddyfile"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/gnupg"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/sshdconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/tlsconf"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/wireguard"
	dkimprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dkim"
	dnsprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dns"
	quicprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/quic"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/sshprobe"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/starttls"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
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
	catalog.BindRunner(catalog.CheckDNSSECKeys, func(obs catalog.Observations) []catalog.Finding {
		v, ok := obs[catalog.ObservationDNS].(dnsprobe.ZoneObservation)
		if !ok {
			return nil
		}
		return dnschecks.Only(catalog.CheckDNSSECKeys, dnschecks.Zone(v))
	})
	catalog.BindRunner(catalog.CheckDNSSECDS, func(obs catalog.Observations) []catalog.Finding {
		v, ok := obs[catalog.ObservationDNS].(dnsprobe.ZoneObservation)
		if !ok {
			return nil
		}
		return dnschecks.Only(catalog.CheckDNSSECDS, dnschecks.Zone(v))
	})
	catalog.BindRunner(catalog.CheckDNSSECZone, func(obs catalog.Observations) []catalog.Finding {
		v, ok := obs[catalog.ObservationDNS].(dnsprobe.ZoneObservation)
		if !ok {
			return nil
		}
		return dnschecks.Only(catalog.CheckDNSSECZone, dnschecks.Zone(v))
	})
	catalog.BindRunner(catalog.CheckDKIMKey, func(obs catalog.Observations) []catalog.Finding {
		v, ok := obs[catalog.ObservationDKIM].(dkimprobe.Observation)
		if !ok {
			return nil
		}
		return dnschecks.Only(catalog.CheckDKIMKey, dnschecks.DKIM(v))
	})
	catalog.BindRunner(catalog.CheckDKIMRecord, func(obs catalog.Observations) []catalog.Finding {
		v, ok := obs[catalog.ObservationDKIM].(dkimprobe.Observation)
		if !ok {
			return nil
		}
		return dnschecks.Only(catalog.CheckDKIMRecord, dnschecks.DKIM(v))
	})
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
	catalog.BindRunner(catalog.CheckQUICTransport, func(obs catalog.Observations) []catalog.Finding {
		value, ok := obs[catalog.ObservationQUIC].(quicprobe.Observation)
		if !ok {
			return nil
		}
		return quicchecks.Transport(value)
	})
	bindLocal(catalog.CheckSSHDConfig, sshdchecks.Config)
	bindLocal(catalog.CheckWireGuardPSK, wireguardchecks.PSK)
	bindLocal(catalog.CheckCaddyTLS, caddychecks.TLS)
	bindLocal(catalog.CheckGnuPGKeys, gnupgchecks.Keys)
	bindLocal(catalog.CheckTLSConfGroups, tlsconfchecks.Groups)
	bindLocal(catalog.CheckTLSConfProtocols, tlsconfchecks.Protocols)
	bindLocal(catalog.CheckTLSConfDHParam, tlsconfchecks.DHParam)
	bindLocal(catalog.CheckOpenVPNTLSCrypt, openvpnchecks.TLSCrypt)
}

// bindLocal binds a local audit check to its typed observation under the
// local key.
func bindLocal[T sshdconfig.Observation | wireguard.Summary | caddyfile.Config | gnupg.Listing | tlsconf.Observation](id catalog.CheckID, run func(T) []catalog.Finding) {
	catalog.BindRunner(id, func(obs catalog.Observations) []catalog.Finding {
		value, ok := obs[catalog.ObservationLocal].(T)
		if !ok {
			return nil
		}
		return run(value)
	})
}
