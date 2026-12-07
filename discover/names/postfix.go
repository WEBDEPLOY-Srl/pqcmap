// SPDX-License-Identifier: Apache-2.0

package names

import (
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/report"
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
const postfixMyDomain = "mydomain"

// Postfix extracts myhostname from main.cf; values that expand parameters
// ($mydomain) are skipped.
func Postfix(op Opener) Result {
	var res Result
	mailDomains := map[string]bool{}
	addMailDomain := func(clean string) {
		if strings.Contains(clean, ".") && !mailDomains[clean] {
			res.MailDomains = append(res.MailDomains, clean)
			mailDomains[clean] = true
		}
	}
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
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if strings.Contains(value, "$") {
			continue
		}
		switch key {
		case postfixMyHostname:
			if clean, ok := Clean(value); ok {
				for _, port := range MailPorts {
					if res.reserveName() {
						res.Names = append(res.Names, Name{Name: clean, Port: port, Source: report.NameSourcePostfix})
					}
				}
				labels := strings.Split(clean, ".")
				if len(labels) > 1 {
					addMailDomain(strings.Join(labels[1:], "."))
				}
			}
		case postfixMyDomain:
			if clean, ok := Clean(value); ok {
				addMailDomain(clean)
			}
		}
	}
	return res
}
