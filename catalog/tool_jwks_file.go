// SPDX-License-Identifier: Apache-2.0

package catalog

func init() {
	// jwks-file audits an explicit path only; the file's own directory is its
	// approved root, so the detection data names no files.
	Register(Tool{ID: ToolJWKSFile, Name: "JWKS file", Kind: KindLocal,
		Checks: []Check{tlsCert.With()},
		Detection: Detection{
			Scheme:   AuditScheme(ToolJWKSFile),
			STARTTLS: UpgradeNone,
		}})
}
