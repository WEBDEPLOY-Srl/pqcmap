// SPDX-License-Identifier: Apache-2.0

package local

import "github.com/WEBDEPLOY-Srl/pqcmap/catalog"

func init() { registerRunner(catalog.ToolWireGuardConfig, RunWireGuard) }
