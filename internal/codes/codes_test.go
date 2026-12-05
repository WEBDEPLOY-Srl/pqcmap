// SPDX-License-Identifier: Apache-2.0
package codes

import "testing"

func TestErrorEnumParsers(t *testing.T) {
	if parsed, err := ParseErrorCode(string(CodeDNS)); err != nil || parsed != CodeDNS {
		t.Fatalf("error code=%q err=%v", parsed, err)
	}
	if _, err := ParseErrorCode("invalid-enum"); err == nil {
		t.Fatal("accepted invalid error code")
	}
	if parsed, err := ParseErrorStage(string(StageInternal)); err != nil || parsed != StageInternal {
		t.Fatalf("error stage=%q err=%v", parsed, err)
	}
	if _, err := ParseErrorStage("invalid-enum"); err == nil {
		t.Fatal("accepted invalid error stage")
	}
}
