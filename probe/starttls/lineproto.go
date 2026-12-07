// SPDX-License-Identifier: Apache-2.0

package starttls

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
)

const (
	maxLineBytes        = 1024
	maxReplyLines       = 64
	maxSMTPExtensions   = maxReplyLines - 1
	maxIMAPCapabilities = 64
)

var errLineTooLong = errors.New("protocol line exceeds 1024 bytes")
var errTooManyLines = errors.New("protocol reply exceeds 64 lines")
var errInvalidLineEnding = errors.New("protocol line must end with CRLF")
var ErrMalformedReply = errors.New("malformed STARTTLS reply")

type malformedReplyError struct{ cause error }

func (err malformedReplyError) Error() string        { return err.cause.Error() }
func (err malformedReplyError) Unwrap() error        { return err.cause }
func (err malformedReplyError) Is(target error) bool { return target == ErrMalformedReply }

func malformedReply(err error) error {
	if err == nil || errors.Is(err, ErrMalformedReply) {
		return err
	}
	return malformedReplyError{cause: err}
}

type lineReader struct{ reader *bufio.Reader }

func newLineReader(conn net.Conn) *lineReader {
	return &lineReader{reader: bufio.NewReaderSize(conn, maxLineBytes)}
}

func (reader *lineReader) read() (string, error) {
	raw, err := reader.reader.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) || len(raw) > maxLineBytes {
		return "", errLineTooLong
	}
	if err != nil {
		return "", err
	}
	if len(raw) < 2 || raw[len(raw)-2] != '\r' || bytes.Contains(raw[:len(raw)-2], []byte{'\r'}) {
		return "", errInvalidLineEnding
	}
	return sanitize.Remote(raw[:len(raw)-2], maxLineBytes), nil
}

func (reader *lineReader) buffered() int { return reader.reader.Buffered() }

type smtpReply struct {
	code  SMTPReplyCode
	lines []string
}

func readSMTPReply(reader *lineReader) (smtpReply, error) {
	first, err := reader.read()
	if err != nil {
		return smtpReply{}, malformedReply(err)
	}
	code, separator, err := parseSMTPStatus(first)
	if err != nil {
		return smtpReply{}, malformedReply(err)
	}
	reply := smtpReply{code: code, lines: []string{first}}
	if separator != '-' {
		return reply, nil
	}
	for len(reply.lines) < maxReplyLines {
		line, readErr := reader.read()
		if readErr != nil {
			return smtpReply{}, malformedReply(readErr)
		}
		nextCode, nextSeparator, parseErr := parseSMTPStatus(line)
		if parseErr != nil || nextCode != code {
			return smtpReply{}, malformedReply(errors.New("invalid SMTP continuation"))
		}
		reply.lines = append(reply.lines, line)
		if nextSeparator == ' ' {
			return reply, nil
		}
		if nextSeparator != '-' {
			return smtpReply{}, malformedReply(errors.New("invalid SMTP separator"))
		}
	}
	return smtpReply{}, malformedReply(errTooManyLines)
}

func parseSMTPStatus(line string) (SMTPReplyCode, byte, error) {
	if len(line) < 4 || line[0] < '0' || line[0] > '9' || line[1] < '0' || line[1] > '9' || line[2] < '0' || line[2] > '9' || (line[3] != '-' && line[3] != ' ') {
		return 0, 0, malformedReply(errors.New("invalid SMTP reply"))
	}
	code, err := strconv.Atoi(line[:3])
	if err != nil {
		return 0, 0, malformedReply(errors.New("invalid SMTP reply code"))
	}
	return SMTPReplyCode(code), line[3], nil
}

func smtpExtensions(reply smtpReply) []string {
	extensions := make([]string, 0, maxSMTPExtensions)
	for _, line := range reply.lines[1:] {
		if len(line) <= 4 {
			continue
		}
		fields := strings.Fields(line[4:])
		if len(fields) > 0 {
			extensions = append(extensions, sanitize.Remote([]byte(fields[0]), 128))
		}
	}
	return extensions
}

func hasSMTPStartTLS(extensions []string) bool {
	for _, extension := range extensions {
		if strings.EqualFold(extension, string(CapabilitySTARTTLS)) {
			return true
		}
	}
	return false
}

func parseIMAPGreeting(line string) IMAPGreeting {
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.EqualFold(fields[0], string(imapResponseUntagged)) {
		return IMAPGreetingUnknown
	}
	switch {
	case strings.EqualFold(fields[1], string(imapResponseOK)):
		return IMAPGreetingOK
	case strings.EqualFold(fields[1], string(imapResponsePREAUTH)):
		return IMAPGreetingPREAUTH
	default:
		return IMAPGreetingUnknown
	}
}

func imapTaggedOK(line string, tag IMAPTag) bool {
	fields := strings.Fields(line)
	return len(fields) >= 2 && strings.EqualFold(fields[0], string(tag)) && strings.EqualFold(fields[1], string(imapResponseOK))
}

func imapTaggedFailure(line string, tag IMAPTag) bool {
	fields := strings.Fields(line)
	return len(fields) >= 2 && strings.EqualFold(fields[0], string(tag)) && !strings.EqualFold(fields[1], string(imapResponseOK))
}

func imapCapabilities(line string, limit int) []string {
	fields := strings.Fields(line)
	if limit <= 0 || len(fields) < 2 || !strings.EqualFold(fields[0], string(imapResponseUntagged)) || !strings.EqualFold(fields[1], string(imapResponseCapability)) {
		return nil
	}
	count := len(fields) - 2
	if count > limit {
		count = limit
	}
	capabilities := make([]string, 0, count)
	for _, capability := range fields[2 : 2+count] {
		capabilities = append(capabilities, sanitize.Remote([]byte(capability), 128))
	}
	return capabilities
}

func imapLineHasStartTLS(line string) bool {
	fields := strings.Fields(line)
	if len(fields) < 2 || !strings.EqualFold(fields[0], string(imapResponseUntagged)) || !strings.EqualFold(fields[1], string(imapResponseCapability)) {
		return false
	}
	return hasIMAPStartTLS(fields[2:])
}

func hasIMAPStartTLS(capabilities []string) bool {
	for _, capability := range capabilities {
		if strings.EqualFold(capability, string(CapabilitySTARTTLS)) {
			return true
		}
	}
	return false
}
