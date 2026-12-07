// SPDX-License-Identifier: Apache-2.0

package wireguard

import (
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzWireGuardConfig(f *testing.F) {
	f.Add([]byte("[Interface]\nPrivateKey = redacted\n[Peer]\nPresharedKey = redacted\n"))
	f.Add([]byte("[Peer"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var cfg Config
		fuzzcheck.CheckAllocations(t, data, 16, 1<<20, func() { cfg = Parse(data) })
		if len(cfg.Peers) > maxPeers || len(cfg.Problems) > maxProblems {
			t.Fatal("parser exceeded declared output caps")
		}
	})
}
