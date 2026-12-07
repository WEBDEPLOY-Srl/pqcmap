// SPDX-License-Identifier: Apache-2.0

package dns

import (
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// ParseResolverAddress accepts a numeric IP and optional port. It performs no
// resolution and opens no files or sockets.
func ParseResolverAddress(raw string) (string, error) {
	if ip, err := netip.ParseAddr(raw); err == nil {
		return net.JoinHostPort(ip.String(), "53"), nil
	}
	host, port, err := net.SplitHostPort(raw)
	if err != nil {
		return "", fmt.Errorf("resolver must be IP[:port]")
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return "", fmt.Errorf("resolver must be a numeric IP address")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", fmt.Errorf("resolver port must be 1..65535")
	}
	return net.JoinHostPort(ip.String(), strconv.Itoa(n)), nil
}
