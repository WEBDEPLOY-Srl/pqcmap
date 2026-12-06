// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package discover

import (
	"context"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqgrade/catalog"
	"github.com/WEBDEPLOY-Srl/pqgrade/report"
)

func TestNonLinuxStubsReportUnsupportedPlatform(t *testing.T) {
	res := Local(context.Background(), Options{})
	if len(res.Unchecked) != 1 || res.Unchecked[0].Reason != report.UncheckedUnsupportedPlatform || res.Unchecked[0].Kind != report.UncheckedKindPlatform {
		t.Fatalf("unchecked %+v", res.Unchecked)
	}
	for _, s := range res.Coverage.SourcesSkipped {
		if s.Reason != catalog.CoverageUnsupportedPlatform {
			t.Fatalf("skipped %+v", s)
		}
	}
	if _, _, reason, err := OpenUnderRoots("/etc/ssh/sshd_config", []string{"/etc/ssh"}); reason != ReasonUnsupportedPlatform || err == nil {
		t.Fatalf("OpenUnderRoots reason %q", reason)
	}
	if _, _, reason, _ := OpenDirUnderRoots("/etc/ssh", []string{"/etc/ssh"}); reason != ReasonUnsupportedPlatform {
		t.Fatalf("OpenDirUnderRoots reason %q", reason)
	}
	if res := Glob("/etc/ssh/*.conf", []string{"/etc/ssh"}); res.Reason != ReasonUnsupportedPlatform {
		t.Fatalf("Glob reason %q", res.Reason)
	}
}
