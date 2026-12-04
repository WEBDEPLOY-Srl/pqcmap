// SPDX-License-Identifier: Apache-2.0
package checks

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
)

func TestEveryCatalogCheckHasRunner(t *testing.T) {
	for _, tool := range catalog.Default.Tools {
		for _, check := range tool.Checks {
			if check.Run == nil {
				t.Errorf("%s has no runner", check.ID)
			}
		}
	}
}
