// SPDX-License-Identifier: Apache-2.0

package docs

import "embed"

// Checks contains the operator guides distributed with the CLI.
//
//go:embed checks/*.md
var Checks embed.FS
