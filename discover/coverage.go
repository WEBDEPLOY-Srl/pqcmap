// SPDX-License-Identifier: Apache-2.0
package discover

import (
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// CoverageNotes are the fixed sentences of every coverage manifest.
var CoverageNotes = []string{
	"containers in other network namespaces are visible only when " + string(report.ScannerPQGrade) + " runs as root",
	"UDP listeners are inventoried, not probed",
	"listeners in other network namespaces (unpublished container ports) are inventoried, not probed; published ports are probed through their host listener",
	"port hints and nmap service names never identify a service",
	"files the invoking user cannot read are listed as " + string(report.UncheckedRootRequired) + "; rerun with sudo to include them",
	string(report.ScannerPQGrade) + " never scans ports; remote hosts come from an nmap XML file",
}

// rootOnlySources are the sources whose files are readable only by root on
// every known layout; a non-root run always lists them as root_required.
var rootOnlySources = []catalog.CoverageSource{catalog.SourceWireGuardConfig, catalog.SourceLetsEncrypt, catalog.SourceSSLPrivate, catalog.SourceCaddyData}

// localSources are every source a local run may examine; --from-nmap lists
// them as disabled_by_flag and a non-Linux run as unsupported_platform.
var localSources = []catalog.CoverageSource{
	catalog.SourceProcNetTCP, catalog.SourceProcNetUDP, catalog.SourceProcessMap, catalog.SourceNetNS,
	catalog.SourceCaddyfile, catalog.SourceCaddyJSON, catalog.SourceNginx, catalog.SourcePostfix, catalog.SourceHostname,
	catalog.SourceDPKG, catalog.SourcePacman, catalog.SourceSSHHostkeysPub, catalog.SourceSSHdConfig,
	catalog.SourceWireGuardConfig, catalog.SourceGnuPGKeyring, catalog.SourceLetsEncrypt, catalog.SourceSSLPrivate, catalog.SourceCaddyData,
}

// sourceForGlob maps a tool's detection glob to its coverage source.
func sourceForGlob(tool catalog.ToolID, glob string) (catalog.CoverageSource, bool) {
	switch {
	case strings.HasPrefix(glob, "/etc/ssh/ssh_host_"):
		return catalog.SourceSSHHostkeysPub, true
	case strings.HasPrefix(glob, "/etc/letsencrypt/"):
		return catalog.SourceLetsEncrypt, true
	case strings.HasPrefix(glob, "/etc/ssl/private/"):
		return catalog.SourceSSLPrivate, true
	case strings.HasPrefix(glob, "/var/lib/caddy/.local/share/caddy/"):
		return catalog.SourceCaddyData, true
	case strings.HasPrefix(glob, "/var/lib/caddy/.config/caddy/"):
		return catalog.SourceCaddyJSON, true
	}
	switch tool {
	case catalog.ToolSSHDConfig:
		return catalog.SourceSSHdConfig, true
	case catalog.ToolWireGuardConfig:
		return catalog.SourceWireGuardConfig, true
	case catalog.ToolCaddyfile:
		return catalog.SourceCaddyfile, true
	case catalog.ToolGnuPGKeyring:
		return catalog.SourceGnuPGKeyring, true
	}
	return "", false
}

// supportedProtocol maps a registered scanner scheme to the manifest value.
func supportedProtocol(s catalog.Scheme) (catalog.SupportedProtocol, bool) {
	switch s {
	case catalog.SchemeTLS:
		return catalog.SupportedTLS, true
	case catalog.SchemeSSH:
		return catalog.SupportedSSH, true
	case catalog.SchemeSMTP:
		return catalog.SupportedSMTPSTARTTLS, true
	case catalog.SchemeIMAP:
		return catalog.SupportedIMAPSTARTTLS, true
	}
	return "", false
}

type coverageBuilder struct {
	examined    []catalog.CoverageSource
	skipped     []report.CoverageSkipped
	parseErrors []catalog.CoverageSource
	schemes     map[catalog.Scheme]bool
}

// parseError records a source with a file over the read bound. It is kept
// next to an examined entry (other files of the source were read) and
// replaces not_present (the file exists but was not read).
func (c *coverageBuilder) parseError(s catalog.CoverageSource) {
	for _, e := range c.parseErrors {
		if e == s {
			return
		}
	}
	c.parseErrors = append(c.parseErrors, s)
}

func (c *coverageBuilder) examine(s catalog.CoverageSource) {
	for _, e := range c.examined {
		if e == s {
			return
		}
	}
	c.examined = append(c.examined, s)
}

func (c *coverageBuilder) skip(s catalog.CoverageSource, reason catalog.SkippedReason) {
	for _, e := range c.skipped {
		if e.Source == s {
			return
		}
	}
	c.skipped = append(c.skipped, report.CoverageSkipped{Source: s, Reason: reason})
}

// source records a source that was attempted: examined when its input was
// read, not_present otherwise.
func (c *coverageBuilder) source(s catalog.CoverageSource, read bool) {
	if read {
		c.examine(s)
	} else {
		c.skip(s, catalog.CoverageNotPresent)
	}
}

func (c *coverageBuilder) build() report.Coverage {
	cov := report.NewCoverage()
	cov.SourcesExamined = append(cov.SourcesExamined, c.examined...)
	for _, s := range c.skipped {
		drop := false
		for _, e := range c.examined {
			drop = drop || e == s.Source
		}
		for _, e := range c.parseErrors {
			drop = drop || (e == s.Source && s.Reason == catalog.CoverageNotPresent)
		}
		if !drop {
			cov.SourcesSkipped = append(cov.SourcesSkipped, s)
		}
	}
	for _, s := range c.parseErrors {
		cov.SourcesSkipped = append(cov.SourcesSkipped, report.CoverageSkipped{Source: s, Reason: catalog.CoverageParseError})
	}
	for _, scheme := range []catalog.Scheme{catalog.SchemeTLS, catalog.SchemeSSH, catalog.SchemeSMTP, catalog.SchemeIMAP} {
		if p, ok := supportedProtocol(scheme); ok && c.schemes[scheme] {
			cov.ProtocolsSupported = append(cov.ProtocolsSupported, p)
		}
	}
	for _, row := range catalog.CoverageRows {
		cov.ProtocolsNotSupported = append(cov.ProtocolsNotSupported, report.CoverageProtocol{Protocol: row.Protocol, Ports: append([]int{}, row.Ports...), Transport: row.Transport, Reason: row.Reason})
	}
	cov.Notes = append(cov.Notes, CoverageNotes...)
	return cov
}
