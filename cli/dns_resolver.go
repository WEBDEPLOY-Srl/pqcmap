// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"errors"
	"fmt"

	"github.com/WEBDEPLOY-Srl/pqcmap/discover"
	dnsprobe "github.com/WEBDEPLOY-Srl/pqcmap/probe/dns"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

var dnsResolverRoots = []string{"/etc", "/run/systemd/resolve", "/run/NetworkManager", "/run/resolvconf"}

type dnsResolverSelection struct {
	servers   []string
	notices   []string
	unchecked []report.Unchecked
}

func dnsResolvers(explicit string, files discover.FileAccess, extraRoots ...string) (dnsResolverSelection, error) {
	if explicit != "" {
		server, err := dnsprobe.ParseResolverAddress(explicit)
		if err != nil {
			return dnsResolverSelection{}, err
		}
		return dnsResolverSelection{servers: []string{server}}, nil
	}
	if files == nil {
		files = discover.WalkAccess{}
	}
	roots := append(append([]string(nil), dnsResolverRoots...), extraRoots...)
	f, _, reason, err := files.Open("/etc/resolv.conf", roots)
	if err != nil {
		if reason == discover.ReasonUnsupportedPlatform {
			return dnsResolverSelection{}, fmt.Errorf("cannot read /etc/resolv.conf on this platform; set --%s", FlagResolver)
		}
		selection := dnsResolverSelection{}
		if uncheckedReason, ok := reason.Unchecked(); ok {
			detail := "unable to read /etc/resolv.conf"
			var pathErr *discover.PathError
			if errors.As(err, &pathErr) && pathErr.Detail != "" {
				detail = pathErr.Detail
			}
			selection.unchecked = append(selection.unchecked, report.Unchecked{Kind: report.UncheckedKindFile, Subject: "/etc/resolv.conf", Reason: uncheckedReason, Detail: detail})
		}
		return selection, fmt.Errorf("open resolv.conf: %w", err)
	}
	if f == nil {
		return dnsResolverSelection{}, fmt.Errorf("open resolv.conf: no file")
	}
	defer f.Close()
	data, err := discover.ReadBounded(f, 64<<10)
	if err != nil {
		return dnsResolverSelection{unchecked: []report.Unchecked{{Kind: report.UncheckedKindFile, Subject: "/etc/resolv.conf", Reason: report.UncheckedTruncated, Detail: "resolv.conf read cap exceeded"}}}, fmt.Errorf("read resolv.conf: %w", err)
	}
	servers, notices, err := dnsprobe.ResolverFromFileDetailed(data)
	selection := dnsResolverSelection{servers: servers, notices: notices}
	if err != nil {
		selection.unchecked = append(selection.unchecked, report.Unchecked{Kind: report.UncheckedKindFile, Subject: "/etc/resolv.conf", Reason: report.UncheckedTruncated, Detail: "no usable numeric nameserver in resolv.conf"})
		return selection, err
	}
	return selection, nil
}
