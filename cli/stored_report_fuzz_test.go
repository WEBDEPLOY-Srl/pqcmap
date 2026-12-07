// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"bytes"
	"errors"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
	"github.com/WEBDEPLOY-Srl/pqcmap/report"
)

func FuzzDecodeStoredReport(f *testing.F) {
	f.Add([]byte("{}"))
	f.Add([]byte("not json"))
	stored := report.New(catalog.Pragmatic, "fixture", "fixture")
	var encoded bytes.Buffer
	if err := stored.JSON(&encoded); err == nil {
		f.Add(encoded.Bytes())
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip()
		}
		var parsed report.Report
		var err error
		fuzzcheck.CheckAllocations(t, data, 256, 1<<20, func() {
			parsed, err = decodeStoredReport(data)
		})
		if err != nil {
			if !errors.Is(err, ErrInvalidStoredReport) {
				t.Fatalf("rejection lacks ErrInvalidStoredReport: %T %v", err, err)
			}
			return
		}
		if len(parsed.Targets) > len(data) {
			t.Fatalf("decoded targets=%d exceed input-size cap %d", len(parsed.Targets), len(data))
		}
	})
}
