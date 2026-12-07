// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"context"
	"net"
)

// Dialer is the only socket boundary used by the DNS client.
type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func dial(ctx context.Context, dialer Dialer, network, address string) (net.Conn, error) {
	return dialer.DialContext(ctx, network, address)
}
