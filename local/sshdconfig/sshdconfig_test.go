// SPDX-License-Identifier: Apache-2.0
package sshdconfig

import (
	"math/rand"
	"path"
	"strings"
	"testing"
)

// TestWildcardMatchesPathMatch compares the matcher with path.Match, which
// has the same "*" and "?" semantics for names without "/", "[" or "\\".
func TestWildcardMatchesPathMatch(t *testing.T) {
	rng := rand.New(rand.NewSource(1))
	alphabet := "ab-*?"
	names := append(KnownKEX(), "", "a", "ab", "a-b", "aaa")
	for i := 0; i < 5000; i++ {
		n := rng.Intn(8)
		var b strings.Builder
		for j := 0; j < n; j++ {
			b.WriteByte(alphabet[rng.Intn(len(alphabet))])
		}
		pattern := b.String()
		for _, name := range names {
			want, _ := path.Match(pattern, name)
			if got := wildcard(pattern, name); got != want {
				t.Fatalf("pattern %q name %q: got %v want %v", pattern, name, got, want)
			}
		}
	}
}
