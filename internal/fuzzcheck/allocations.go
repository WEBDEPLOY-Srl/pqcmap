// SPDX-License-Identifier: Apache-2.0

// Package fuzzcheck contains shared assertions for bounded parser fuzz targets.
package fuzzcheck

import (
	"runtime/metrics"
	"testing"
)

const allocationMetric = "/gc/heap/allocs:bytes"

// CheckAllocations runs parse and fails when its heap allocations exceed
// perByte*len(input)+fixed bytes. fixed includes the fuzz harness and metric
// sampling overhead.
func CheckAllocations(t testing.TB, input []byte, perByte, fixed uint64, parse func()) {
	t.Helper()
	if parse == nil {
		t.Fatal("nil parser callback")
	}
	samples := []metrics.Sample{{Name: allocationMetric}}
	metrics.Read(samples)
	if samples[0].Value.Kind() != metrics.KindUint64 {
		t.Fatalf("metric %s has kind %v; want uint64", allocationMetric, samples[0].Value.Kind())
	}
	before := samples[0].Value.Uint64()
	parse()
	metrics.Read(samples)
	if samples[0].Value.Kind() != metrics.KindUint64 {
		t.Fatalf("metric %s has kind %v; want uint64", allocationMetric, samples[0].Value.Kind())
	}
	after := samples[0].Value.Uint64()
	if after < before {
		t.Fatalf("metric %s decreased from %d to %d", allocationMetric, before, after)
	}
	allocated := after - before
	maxUint64 := ^uint64(0)
	inputBytes := uint64(len(input))
	limit := maxUint64
	if perByte == 0 {
		limit = fixed
	} else if inputBytes <= (maxUint64-fixed)/perByte {
		limit = perByte*inputBytes + fixed
	}
	if allocated > limit {
		t.Fatalf("parser allocated %d bytes for %d input bytes; budget %d*len(input)+%d = %d", allocated, len(input), perByte, fixed, limit)
	}
}
