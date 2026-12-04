// SPDX-License-Identifier: Apache-2.0
package sanitize

import (
	"strings"
	"testing"
)

func TestRemoteMakesHostileTextPrintableAndBounded(t *testing.T) {
	got := Remote([]byte("SSH-2.0-\x1b[31mevil\x1b[0m\r\n"+strings.Repeat("x", 2000)), 255)
	if len(got) > 255 {
		t.Fatalf("output length %d exceeds cap", len(got))
	}
	if strings.ContainsAny(got, "\x1b\r\n") {
		t.Fatalf("control characters remain: %q", got)
	}
	if !strings.Contains(got, "\\u{1b}") {
		t.Fatalf("escape not rendered visibly: %q", got)
	}
}

func TestRemoteEscapesBidiAndInvalidUTF8(t *testing.T) {
	got := Remote([]byte("name\xe2\x80\xae\xff"), 100)
	if !strings.Contains(got, "\\u{202e}") || !strings.Contains(got, "�") {
		t.Fatalf("unexpected result %q", got)
	}
}

func TestRemoteEscapesLineSeparatorsAndLiteralEscapes(t *testing.T) {
	got := Remote([]byte("a\u2028b\u2029c\\u{1b}\x1b"), 128)
	want := `a\u{2028}b\u{2029}c\\u{1b}\u{1b}`
	if got != want {
		t.Fatalf("Remote() = %q, want %q", got, want)
	}
}
