// SPDX-License-Identifier: Apache-2.0

package catalog

// RunChecks runs every bound check of the tool on the observations, in the
// tool's check order. Checks without a runner (package checks not imported)
// contribute nothing.
func RunChecks(tool ToolID, observed Observations) []Finding {
	var out []Finding
	for _, t := range Default.Tools {
		if t.ID != tool {
			continue
		}
		for _, c := range t.Checks {
			if c.Run != nil {
				out = append(out, c.Run(observed)...)
			}
		}
		break
	}
	return out
}
