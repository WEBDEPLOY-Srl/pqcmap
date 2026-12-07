// SPDX-License-Identifier: Apache-2.0

package starttls

import (
	"errors"
	"fmt"
	"io"
	"net"

	"github.com/WEBDEPLOY-Srl/pqcmap/internal/sanitize"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/pop3"
)

const pop3Terminator = "."

func pop3Prelude(connection net.Conn) (outcome preludeOutcome, err error) {
	cleanExit := false
	defer func() {
		if !cleanExit {
			bestEffortCommand(connection, string(pop3.CommandQUIT))
		}
	}()
	total := 0
	greeting, err := readPOP3Line(connection, &total)
	if err != nil {
		return outcome, err
	}
	response, text, err := pop3.ParseLine(greeting)
	if err != nil {
		return outcome, wrapPOP3ParseError(err)
	}
	outcome.greeting = text
	if response != pop3.ResponseOK {
		return outcome, errors.New("POP3 greeting did not return +OK")
	}
	if err = writeCommand(connection, string(pop3.CommandCAPA)); err != nil {
		return outcome, err
	}
	first, err := readPOP3Line(connection, &total)
	if err != nil {
		return outcome, err
	}
	response, _, err = pop3.ParseLine(first)
	if err != nil {
		return outcome, wrapPOP3ParseError(err)
	}
	if response != pop3.ResponseOK {
		return outcome, errors.New("POP3 CAPA did not return +OK")
	}
	lines := 1
	capabilities := make([]string, 0, 16)
	stls := false
	for {
		if lines >= pop3.MaxReplyLines {
			return outcome, wrapPOP3ParseError(pop3.ErrParseError)
		}
		line, readErr := readPOP3Line(connection, &total)
		if readErr != nil {
			return outcome, readErr
		}
		lines++
		capability, parseErr := pop3.ParseDataLine(line)
		if parseErr != nil {
			return outcome, wrapPOP3ParseError(parseErr)
		}
		if string(line[:len(line)-2]) == pop3Terminator {
			break
		}
		capability = sanitize.Remote([]byte(capability), 128)
		capabilities = append(capabilities, capability)
		if pop3.HasSTLS([]string{capability}) {
			stls = true
		}
	}
	outcome.capabilities = capabilities
	if !stls {
		bestEffortCommand(connection, string(pop3.CommandQUIT))
		cleanExit = true
		return outcome, errNoSTARTTLS
	}
	outcome.offered = true
	if err = writeCommand(connection, string(pop3.CommandSTLS)); err != nil {
		return outcome, err
	}
	accepted, err := readPOP3Line(connection, &total)
	if err != nil {
		return outcome, err
	}
	response, _, err = pop3.ParseLine(accepted)
	if err != nil {
		return outcome, wrapPOP3ParseError(err)
	}
	if response != pop3.ResponseOK {
		return outcome, errors.New("POP3 STLS was not accepted")
	}
	cleanExit = true
	return outcome, nil
}

func readPOP3Line(connection net.Conn, total *int) ([]byte, error) {
	var line [pop3.MaxLineBytes]byte
	for i := range line {
		if *total >= pop3.MaxReadBytes {
			return nil, errPreludeParse
		}
		if _, err := io.ReadFull(connection, line[i:i+1]); err != nil {
			return nil, err
		}
		*total++
		if line[i] == '\n' {
			return line[:i+1], nil
		}
	}
	return nil, errPreludeParse
}

func wrapPOP3ParseError(err error) error {
	if errors.Is(err, pop3.ErrParseError) {
		return fmt.Errorf("%w: %v", errPreludeParse, err)
	}
	return err
}
