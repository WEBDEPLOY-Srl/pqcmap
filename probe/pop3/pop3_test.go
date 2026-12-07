// SPDX-License-Identifier: Apache-2.0

package pop3

import (
	"errors"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func TestParseLinesAndSTLS(t *testing.T) {
	response, lines, err := ParseLines([]byte("+OK capability list\r\nSTLS\r\nUSER\r\n.\r\n"))
	if err != nil || response != ResponseOK || !HasSTLS(lines[:2]) {
		t.Fatalf("ParseLines = %q, %q, %v", response, lines, err)
	}
}

func TestParseLinesRejectsOverCaps(t *testing.T) {
	line := []byte("+OK x\r\n")
	if _, _, err := ParseLines(make([]byte, MaxReadBytes+1)); err == nil {
		t.Fatal("accepted over-cap aggregate")
	}
	if _, _, err := ParseLine(append(make([]byte, MaxLineBytes), '\r', '\n')); err == nil {
		t.Fatal("accepted over-cap line")
	}
	var lines []byte
	for range MaxReplyLines + 1 {
		lines = append(lines, line...)
	}
	if _, _, err := ParseLines(lines); err == nil {
		t.Fatal("accepted over-cap reply lines")
	}
}

func TestParseLineAcceptsCapAndRejectsCapPlusOne(t *testing.T) {
	line := append([]byte("+OK "+strings.Repeat("x", MaxLineBytes-6)), '\r', '\n')
	if len(line) != MaxLineBytes {
		t.Fatalf("test line size = %d", len(line))
	}
	if _, _, err := ParseLine(line); err != nil {
		t.Fatalf("rejected exact line cap: %v", err)
	}
	line = append(line[:len(line)-2], 'x', '\r', '\n')
	if len(line) != MaxLineBytes+1 {
		t.Fatalf("over-cap test line size = %d", len(line))
	}
	if _, _, err := ParseLine(line); err == nil {
		t.Fatal("accepted line cap plus one byte")
	}
}

func TestParseDataLineBoundsProductionMultilineItems(t *testing.T) {
	line := append([]byte(strings.Repeat("x", MaxLineBytes-2)), '\r', '\n')
	if _, err := ParseDataLine(line); err != nil {
		t.Fatalf("rejected exact data-line cap: %v", err)
	}
	line = append([]byte(strings.Repeat("x", MaxLineBytes-1)), '\r', '\n')
	if _, err := ParseDataLine(line); err == nil {
		t.Fatal("accepted data line above cap")
	}
}

func FuzzPOP3Lines(f *testing.F) {
	f.Add([]byte("+OK ready\r\nSTLS\r\n.\r\n"))
	f.Add([]byte("-ERR unavailable\r\n"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 1<<20 {
			t.Skip()
		}
		var response Response
		var lines []string
		var listErr error
		fuzzcheck.CheckAllocations(t, raw, 24, 1<<20, func() {
			response, lines, listErr = ParseLines(raw)
		})
		if listErr != nil {
			if !errors.Is(listErr, ErrParseError) {
				t.Fatalf("rejection lacks ErrParseError: %T %v", listErr, listErr)
			}
		} else if (response != ResponseOK && response != ResponseERR) || len(lines) > MaxReplyLines {
			t.Fatalf("invalid parsed POP3 list: response=%q lines=%d", response, len(lines))
		}

		var lineResponse Response
		var lineText string
		var lineErr error
		fuzzcheck.CheckAllocations(t, raw, 16, 1<<20, func() {
			lineResponse, lineText, lineErr = ParseLine(raw)
		})
		if lineErr != nil && !errors.Is(lineErr, ErrParseError) {
			t.Fatalf("line rejection lacks ErrParseError: %T %v", lineErr, lineErr)
		}
		if lineErr == nil && ((lineResponse != ResponseOK && lineResponse != ResponseERR) || len(lineText) > MaxLineBytes) {
			t.Fatalf("invalid parsed POP3 line: response=%q length=%d", lineResponse, len(lineText))
		}

		var item string
		var itemErr error
		fuzzcheck.CheckAllocations(t, raw, 16, 1<<20, func() {
			item, itemErr = ParseDataLine(raw)
		})
		if itemErr != nil && !errors.Is(itemErr, ErrParseError) {
			t.Fatalf("item rejection lacks ErrParseError: %T %v", itemErr, itemErr)
		}
		if itemErr == nil && len(item) > MaxLineBytes {
			t.Fatalf("data line length = %d; max %d", len(item), MaxLineBytes)
		}
	})
}
