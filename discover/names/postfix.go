// SPDX-License-Identifier: Apache-2.0
package names

import (
	"strings"

	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

// Postfix location and approved root.
var (
	PostfixMainCF = "/etc/postfix/main.cf"
	PostfixRoots  = []string{"/etc/postfix"}
	// MailPorts are the ports a Postfix name fronts: SMTP, submissions and
	// submission. The name is the server's own, not a web site.
	MailPorts = []int{25, 465, 587}
)

const postfixMyHostname = "myhostname"

// Postfix extracts myhostname from main.cf; values that expand parameters
// ($mydomain) are skipped.
func Postfix(op Opener) Result {
	var res Result
	data := op.ReadFile(PostfixMainCF, PostfixRoots)
	if data == nil {
		return res
	}
	res.Read = true
	for _, line := range lines(data) {
		if line == "" || line[0] == '#' || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != postfixMyHostname {
			continue
		}
		value = strings.TrimSpace(value)
		if strings.Contains(value, "$") {
			continue
		}
		for _, port := range MailPorts {
			res.add(value, port, report.NameSourcePostfix)
		}
	}
	return res
}
