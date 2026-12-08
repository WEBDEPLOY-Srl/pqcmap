// SPDX-License-Identifier: Apache-2.0

package checks

import (
	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	sshclientchecks "github.com/WEBDEPLOY-Srl/pqcmap/checks/sshclientconfig"
	"github.com/WEBDEPLOY-Srl/pqcmap/local/sshclientconfig"
)

func init() {
	catalog.BindRunner(catalog.CheckSSHClientConfig, func(obs catalog.Observations) []catalog.Finding {
		value, ok := obs[catalog.ObservationLocal].(sshclientconfig.Observation)
		if !ok {
			return nil
		}
		return sshclientchecks.Config(value)
	})
}
