// SPDX-License-Identifier: Apache-2.0
package local

import (
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/caddyfile"
	"github.com/WEBDEPLOY-Srl/pqgrade/local/sshdconfig"
)

// within fails the test when fn does not return before the deadline.
func within(t *testing.T, d time.Duration, fn func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		fn()
	}()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("did not finish within %s", d)
	}
}

// nestedSnippets is the 714-byte blow-up: seven snippets, each importing the
// previous one eight times, imported by one site.
func nestedSnippets() string {
	var b strings.Builder
	b.WriteString("(s0) {\n\trespond x\n}\n")
	for i := 1; i <= 7; i++ {
		fmt.Fprintf(&b, "(s%d) {\n", i)
		for j := 0; j < 8; j++ {
			fmt.Fprintf(&b, "\timport s%d\n", i-1)
		}
		b.WriteString("}\n")
	}
	b.WriteString("site.example.org {\n\timport s7\n\ttls {\n\t\tcurves x25519\n\t}\n}\n")
	return b.String()
}

func TestCaddyParseBudgetStopsSnippetBlowUp(t *testing.T) {
	config := nestedSnippets()
	if len(config) > 800 {
		t.Fatalf("fixture is %d bytes", len(config))
	}
	f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": config})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var res Result
	within(t, 2*time.Second, func() { res = runCaddy(t, f, "/etc/caddy/Caddyfile") })
	runtime.ReadMemStats(&after)
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
		t.Fatalf("allocated %d bytes", alloc)
	}
	assertPartial(t, res)
}

func assertPartial(t *testing.T, res Result) {
	t.Helper()
	if res.Target == nil || len(res.Target.Findings) != 0 || res.Target.Verdict != catalog.Error {
		t.Fatalf("graded a partial parse: %+v", res.Target)
	}
	var msgs []string
	for _, e := range res.Target.Errors {
		msgs = append(msgs, e.Message)
	}
	joined := strings.Join(msgs, "|")
	if !strings.Contains(joined, string(caddyfile.ProblemParseBudget)) || !strings.Contains(joined, "configuration only partly read") {
		t.Fatalf("errors %q", msgs)
	}
}

func TestCaddyParseBudgetCoversArgumentsAndSubstitution(t *testing.T) {
	args := strings.Repeat(" a", 33)
	tooManyArgs := "(snip) {\n\trespond {args[0]}\n}\nsite.example.org {\n\timport snip" + args + "\n}\n"
	// Each level doubles the substituted text: 2^24 bytes after 24 levels,
	// far past the byte budget long before the line budget.
	var grow strings.Builder
	grow.WriteString("(g0) {\n\trespond {args[0]}\n}\n")
	for i := 1; i <= 24; i++ {
		fmt.Fprintf(&grow, "(g%d) {\n\timport g%d {args[0]}{args[0]}\n}\n", i, i-1)
	}
	grow.WriteString("site.example.org {\n\timport g24 " + strings.Repeat("x", 4096) + "\n}\n")
	for name, config := range map[string]string{"too many arguments": tooManyArgs, "substitution growth": grow.String()} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": config})
			var res Result
			within(t, 2*time.Second, func() { res = runCaddy(t, f, "/etc/caddy/Caddyfile") })
			assertPartial(t, res)
		})
	}
	// A configuration well inside the budget is still graded.
	ok := "(snip) {\n\ttls {\n\t\tcurves {args[0]} secp384r1\n\t}\n}\nsite.example.org {\n\timport snip x25519mlkem768\n}\n"
	res := runCaddy(t, newFixture(t, map[string]string{"/etc/caddy/Caddyfile": ok}), "/etc/caddy/Caddyfile")
	if got := reasonsOf(catalog.CheckCaddyTLS, res.Target); !equal(got, want(catalog.ReasonCaddyTLSCurvesHybridP384Only, catalog.ReasonCaddyTLSKeyTypeDefault, catalog.ReasonCaddyTLSProtocolsAllowTLS12)) {
		t.Fatalf("reasons %v errors %+v", got, res.Target.Errors)
	}
}

func TestSSHDWildcardIsLinear(t *testing.T) {
	pattern := strings.Repeat("*?", 64)
	if len(pattern) != 128 {
		t.Fatalf("pattern is %d characters", len(pattern))
	}
	for _, value := range []string{pattern, "-" + pattern[:127], "+" + pattern[:126] + "x"} {
		within(t, time.Second, func() {
			sshdconfig.Effective(&sshdconfig.Setting{Value: value}, sshdconfig.DefaultsTable[0].KEX, sshdconfig.KnownKEX())
			sshdconfig.Effective(&sshdconfig.Setting{Value: value}, sshdconfig.DefaultsTable[4].HostKeyAlgorithms, sshdconfig.KnownHostKeyAlgorithms())
		})
	}
	f := sshdFixture(t, "KexAlgorithms "+pattern+"\nHostKeyAlgorithms -"+pattern[:127]+"\n", nil)
	within(t, 2*time.Second, func() { runSSHD(t, f, 1000) })
}

// TestCaddySubstitutionSizeDoesNotOverflow plants 65536 placeholders and an
// argument 65536 bytes longer than one: the substituted size is exactly
// 2^32 bytes over the token, which wraps to zero in 32-bit int arithmetic.
// The size must be computed without overflow and rejected before the
// expansion is built, so the test also runs under GOARCH=386.
func TestCaddySubstitutionSizeDoesNotOverflow(t *testing.T) {
	const placeholder = "{args[0]}"
	token := strings.Repeat(placeholder, 1<<16)
	arg := strings.Repeat("a", 1<<16+len(placeholder))
	config := "(big) {\n\trespond " + token + "\n}\nsite.example.org {\n\timport big " + arg + "\n}\n"
	if len(config) > 1<<20 {
		t.Fatalf("fixture is %d bytes", len(config))
	}
	f := newFixture(t, map[string]string{"/etc/caddy/Caddyfile": config})
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var res Result
	within(t, 5*time.Second, func() { res = runCaddy(t, f, "/etc/caddy/Caddyfile") })
	runtime.ReadMemStats(&after)
	if alloc := after.TotalAlloc - before.TotalAlloc; alloc > 64<<20 {
		t.Fatalf("allocated %d bytes: the expansion was built", alloc)
	}
	assertPartial(t, res)
}
