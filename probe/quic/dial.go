// SPDX-License-Identifier: Apache-2.0

package quic

import (
	"context"
	"net"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
)

// Dialer is the only socket boundary used by the QUIC client.
type Dialer interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}

func dial(ctx context.Context, dialer Dialer, address string) (net.Conn, error) {
	return dialer.DialContext(ctx, string(catalog.NetworkUDP), address)
}

func defaultSNI(address string) string {
	if host, _, err := net.SplitHostPort(address); err == nil {
		return host
	}
	return address
}
