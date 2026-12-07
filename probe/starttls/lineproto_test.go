// SPDX-License-Identifier: Apache-2.0
package starttls

import (
	"bufio"
	"errors"
	"net"
	"strings"
	"testing"
)

func TestLineReaderHonors1024ByteCRLFBoundAndSanitizes(t *testing.T) {
	for _, tc := range []struct {
		name, wire string
		wantErr    error
	}{
		{name: "exact maximum", wire: "220 \x1b" + strings.Repeat("x", maxLineBytes-7) + "\r\n"},
		{name: "too long", wire: "220 " + strings.Repeat("x", maxLineBytes-5) + "\r\n", wantErr: errLineTooLong},
		{name: "LF only", wire: "220 ready\n", wantErr: errInvalidLineEnding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client, server := net.Pipe()
			go func() { _, _ = server.Write([]byte(tc.wire)); _ = server.Close() }()
			line, err := newLineReader(client).read()
			_ = client.Close()
			if tc.wantErr != nil {
				if err != tc.wantErr {
					t.Fatalf("error = %v, want %v", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if strings.ContainsRune(line, '\x1b') || !strings.Contains(line, `\u{1b}`) {
				t.Fatalf("line not sanitized: %q", line)
			}
		})
	}
}

func TestSMTPReplyRejectsMoreThan64Lines(t *testing.T) {
	client, server := net.Pipe()
	go func() {
		writer := bufio.NewWriter(server)
		for range maxReplyLines {
			_, _ = writer.WriteString("250-extension\r\n")
			_ = writer.Flush()
		}
		_ = server.Close()
	}()
	_, err := readSMTPReply(newLineReader(client))
	_ = client.Close()
	if !errors.Is(err, errTooManyLines) || !errors.Is(err, ErrMalformedReply) {
		t.Fatalf("error = %v, want %v", err, errTooManyLines)
	}
}
