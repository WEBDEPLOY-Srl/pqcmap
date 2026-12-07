// SPDX-License-Identifier: Apache-2.0

package pgwire

import (
	"bytes"
	"testing"
)

func TestSSLRequestBytes(t *testing.T) {
	if !bytes.Equal([]byte(SSLRequestWire), []byte{0, 0, 0, 8, 4, 210, 22, 47}) {
		t.Fatalf("SSLRequestWire = % x", []byte(SSLRequestWire))
	}
	if got, err := ParseSSLResponse(string(SSLResponseAccepted)); err != nil || got != SSLResponseAccepted {
		t.Fatalf("ParseSSLResponse(S) = %q, %v", got, err)
	}
}
