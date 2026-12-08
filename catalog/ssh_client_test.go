// SPDX-License-Identifier: Apache-2.0

package catalog_test

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	sshclientchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/sshclientconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/sshclientconfig"
)

// sshClientCheckFindings emits every sshconfig.config reason.
func sshClientCheckFindings() []catalog.Finding {
	return sshclientchecks.Config(sshclientconfig.Observation{
		ExplicitDirectives: []sshclientconfig.Directive{sshclientconfig.DirectiveKexAlgorithms},
		ListsFromDefaults:  []sshclientconfig.Directive{sshclientconfig.DirectiveHostKeyAlgorithms},
		BlocksIgnored:      1,
		Unresolved:         []sshclientconfig.Unparsed{{Directive: sshclientconfig.DirectiveKexAlgorithms, Problem: sshclientconfig.ProblemUnresolvedValue}},
		Unparsed:           []sshclientconfig.Unparsed{{Directive: sshclientconfig.DirectiveInclude, Problem: sshclientconfig.ProblemIncludeUnreadable}},
	})
}
