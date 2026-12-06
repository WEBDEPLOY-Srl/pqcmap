// SPDX-License-Identifier: Apache-2.0
package discover

import (
	"errors"
	"net/netip"
	"os"
	"testing"
)

// TestMain makes the real interface listing unreachable from tests: a test
// that reaches the dial-target logic without injecting Options.LocalAddrs
// fails instead of depending on the sandbox it runs in.
func TestMain(m *testing.M) {
	defaultLocalAddrs = func() ([]netip.Addr, error) {
		panic(errors.New("test reached net.InterfaceAddrs; inject Options.LocalAddrs"))
	}
	os.Exit(m.Run())
}

// noLocalAddrs is the hermetic LocalAddrs for tests that bind only loopback
// and any-addresses.
func noLocalAddrs() ([]netip.Addr, error) { return nil, nil }
