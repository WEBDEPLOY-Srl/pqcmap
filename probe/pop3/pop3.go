// SPDX-License-Identifier: Apache-2.0

package pop3

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
)

const (
	MaxLineBytes  = 512
	MaxReplyLines = 64
	MaxReadBytes  = 32 * 1024
)

var ErrParseError = errors.New("invalid or capped POP3 prelude")

// ParseResponse parses one CRLF-terminated POP3 response line.
func ParseLine(raw []byte) (Response, string, error) {
	if len(raw) > MaxLineBytes || len(raw) < 4 || !bytes.HasSuffix(raw, []byte{'\r', '\n'}) || bytes.Contains(raw[:len(raw)-2], []byte{'\r'}) || bytes.Contains(raw[:len(raw)-2], []byte{'\n'}) {
		return "", "", ErrParseError
	}
	line := string(raw[:len(raw)-2])
	marker, _, ok := strings.Cut(line, " ")
	if !ok {
		marker = line
	}
	response, err := ParseResponseType(marker)
	if err != nil {
		return "", "", ErrParseError
	}
	return response, sanitize.Remote([]byte(line), MaxLineBytes), nil
}

// ParseDataLine validates one bounded CRLF-terminated POP3 multiline item.
func ParseDataLine(raw []byte) (string, error) {
	if len(raw) > MaxLineBytes || len(raw) < 2 || !bytes.HasSuffix(raw, []byte{'\r', '\n'}) || bytes.Contains(raw[:len(raw)-2], []byte{'\r'}) || bytes.Contains(raw[:len(raw)-2], []byte{'\n'}) {
		return "", ErrParseError
	}
	return sanitize.Remote(raw[:len(raw)-2], MaxLineBytes), nil
}

// ParseLines parses a bounded collection of CRLF-terminated response lines.
func ParseLines(raw []byte) (Response, []string, error) {
	if len(raw) > MaxReadBytes {
		return "", nil, ErrParseError
	}
	if len(raw) == 0 {
		return "", nil, ErrParseError
	}
	lines := bytes.Split(raw, []byte{'\n'})
	if len(lines) > MaxReplyLines+1 || len(lines[len(lines)-1]) != 0 {
		return "", nil, ErrParseError
	}
	parsed := make([]string, 0, len(lines)-1)
	firstLine := append(append([]byte(nil), lines[0]...), '\n')
	first, _, err := ParseLine(firstLine)
	if err != nil {
		return "", nil, err
	}
	for _, line := range lines[1 : len(lines)-1] {
		wire := append(append([]byte(nil), line...), '\n')
		item, err := ParseDataLine(wire)
		if err != nil {
			return "", nil, err
		}
		parsed = append(parsed, item)
	}
	return first, parsed, nil
}

// HasSTLS reports whether a sanitized capability line advertises STLS.
func HasSTLS(lines []string) bool {
	for _, line := range lines {
		if strings.EqualFold(strings.TrimSpace(line), string(CapabilitySTLS)) {
			return true
		}
	}
	return false
}

func ValidateReplyCount(count int) error {
	if count < 0 || count > MaxReplyLines {
		return fmt.Errorf("%w: reply line cap %d", ErrParseError, MaxReplyLines)
	}
	return nil
}
