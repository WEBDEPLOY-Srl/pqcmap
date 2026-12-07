// SPDX-License-Identifier: Apache-2.0

package starttls

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/fuzzcheck"
)

func FuzzStartTLSLineReader(f *testing.F) {
	f.Add([]byte("220 ready\r\n"))
	f.Add([]byte("220 too long\n"))
	f.Add([]byte(bytes.Repeat([]byte{'x'}, maxLineBytes+2)))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 2048 {
			t.Skip()
		}
		var line string
		var err error
		fuzzcheck.CheckAllocations(t, data, 8, 1<<20, func() {
			reader := &lineReader{reader: bufio.NewReaderSize(bytes.NewReader(data), maxLineBytes)}
			line, err = reader.read()
		})
		if err != nil && !errors.Is(err, errLineTooLong) && !errors.Is(err, errInvalidLineEnding) && !errors.Is(err, io.EOF) {
			t.Fatalf("untyped rejection: %T: %v", err, err)
		}
		if len(line) > maxLineBytes {
			t.Fatalf("line exceeds %d bytes", maxLineBytes)
		}
	})
}

func FuzzSMTPReply(f *testing.F) {
	f.Add([]byte("220 ready\r\n"))
	f.Add([]byte("250-mail.example.invalid\r\n250-STARTTLS\r\n250 OK\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxReplyLines*maxLineBytes {
			t.Skip()
		}
		var reply smtpReply
		var err error
		fuzzcheck.CheckAllocations(t, data, 32, 1<<20, func() {
			reader := &lineReader{reader: bufio.NewReaderSize(bytes.NewReader(data), maxLineBytes)}
			reply, err = readSMTPReply(reader)
		})
		if err != nil && !errors.Is(err, ErrMalformedReply) {
			t.Fatalf("rejection lacks ErrMalformedReply: %T %v", err, err)
		}
		if len(reply.lines) > maxReplyLines {
			t.Fatalf("SMTP reply lines=%d; cap %d", len(reply.lines), maxReplyLines)
		}
	})
}

func FuzzSMTPExtensions(f *testing.F) {
	f.Add([]byte("250-mail.example.invalid\n250-STARTTLS\n250 HELP\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > maxReplyLines*maxLineBytes {
			t.Skip()
		}
		lines := strings.Split(string(data), "\n")
		if len(lines) > maxReplyLines {
			lines = lines[:maxReplyLines]
		}
		reply := smtpReply{lines: lines}
		var extensions []string
		fuzzcheck.CheckAllocations(t, data, 24, 1<<20, func() { extensions = smtpExtensions(reply) })
		if len(extensions) > maxSMTPExtensions {
			t.Fatalf("SMTP extensions=%d; cap %d", len(extensions), maxSMTPExtensions)
		}
		for _, extension := range extensions {
			if len(extension) > 128 {
				t.Fatalf("SMTP extension length=%d; cap 128", len(extension))
			}
		}
	})
}

func FuzzIMAPGreeting(f *testing.F) {
	f.Add("* OK ready")
	f.Add("* PREAUTH ready")
	f.Fuzz(func(t *testing.T, line string) {
		if len(line) > maxLineBytes {
			t.Skip()
		}
		greetingBytes := []byte(line)
		var got IMAPGreeting
		fuzzcheck.CheckAllocations(t, greetingBytes, 16, 1<<20, func() { got = parseIMAPGreeting(line) })
		switch got {
		case IMAPGreetingUnknown, IMAPGreetingOK, IMAPGreetingPREAUTH:
		default:
			t.Fatalf("unknown IMAP greeting enum %q", got)
		}
	})
}

func FuzzIMAPCapabilities(f *testing.F) {
	f.Add("* CAPABILITY IMAP4rev1 STARTTLS")
	f.Add("* OK greeting")
	f.Fuzz(func(t *testing.T, line string) {
		if len(line) > 64<<10 {
			t.Skip()
		}
		input := []byte(line)
		var capabilities []string
		fuzzcheck.CheckAllocations(t, input, 24, 1<<20, func() {
			capabilities = imapCapabilities(line, maxIMAPCapabilities)
		})
		if len(capabilities) > maxIMAPCapabilities {
			t.Fatalf("IMAP capabilities=%d; cap %d", len(capabilities), maxIMAPCapabilities)
		}
		for _, capability := range capabilities {
			if len(capability) > 128 {
				t.Fatalf("IMAP capability length=%d; cap 128", len(capability))
			}
		}
	})
}
