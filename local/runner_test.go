// SPDX-License-Identifier: Apache-2.0

package local

import (
	"context"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

func TestEveryLocalToolHasRegisteredRunner(t *testing.T) {
	want := map[catalog.ToolID]bool{}
	for _, tool := range catalog.Default.Tools {
		if tool.Kind == catalog.KindLocal {
			want[tool.ID] = true
		}
	}
	if len(Runners) != len(want) {
		t.Fatalf("registered runners = %d, local tools = %d", len(Runners), len(want))
	}
	for tool := range want {
		if Runners[tool] == nil {
			t.Errorf("no runner registered for %s", tool)
		}
	}
}

func TestRegisterRunnerRejectsDuplicateNilAndNonLocal(t *testing.T) {
	dummy := func(context.Context, Options) Result { return Result{} }
	for _, tc := range []struct {
		name string
		fn   func()
	}{
		{name: "duplicate", fn: func() { registerRunner(catalog.ToolSSHDConfig, dummy) }},
		{name: "nil", fn: func() { registerRunner(catalog.ToolTLS, nil) }},
		{name: "non-local", fn: func() { registerRunner(catalog.ToolTLS, dummy) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer func() {
				if recover() == nil {
					t.Fatal("registration did not panic")
				}
			}()
			tc.fn()
		})
	}
}
