// SPDX-License-Identifier: Apache-2.0

package sanitize

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Remote bounds and makes untrusted text safe for terminals and reports.
func Remote(raw []byte, max int) string {
	s := strings.ToValidUTF8(string(raw), "�")
	var b strings.Builder
	for _, r := range s {
		token := string(r)
		if r == '\r' || r == '\n' {
			token = " "
		} else if r == '\\' {
			token = "\\\\"
		} else if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Co, unicode.Cn, unicode.Zl, unicode.Zp) {
			token = "\\u{" + strconv.FormatInt(int64(r), 16) + "}"
		} else if r == utf8.RuneError {
			token = "�"
		}
		if b.Len()+len(token) > max {
			break
		}
		b.WriteString(token)
	}
	return b.String()
}
