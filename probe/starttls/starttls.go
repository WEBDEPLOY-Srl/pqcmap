// SPDX-License-Identifier: Apache-2.0

package starttls

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/WEBDEPLOY-Srl/pqcmap/catalog"
	"github.com/WEBDEPLOY-Srl/pqcmap/internal/codes"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/ldap"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/pgwire"
	"github.com/WEBDEPLOY-Srl/pqcmap/probe/tlsprobe"
)

type Options struct {
	Address     string
	SNI         string
	Timeout     time.Duration
	MinInterval time.Duration
	Dial        func(context.Context) (net.Conn, error)
}

type Observation struct {
	Protocol       catalog.UpgradeProtocol
	Outcome        OfferOutcome
	Offered        bool
	Greeting       string
	EHLOExtensions []string
	Capabilities   []string
	TLS            *tlsprobe.Observation
	ErrorCode      codes.ErrorCode
	ErrorStage     codes.ErrorStage
	LDAPResultCode ldap.ResultCode
	PGSQLResponse  pgwire.SSLResponse
}

var errNoSTARTTLS = errors.New("STARTTLS not offered")

func ScanSMTP(ctx context.Context, options Options) Observation {
	return scan(ctx, options, catalog.UpgradeSMTP)
}
func ScanIMAP(ctx context.Context, options Options) Observation {
	return scan(ctx, options, catalog.UpgradeIMAP)
}
func ScanPOP3(ctx context.Context, options Options) Observation {
	return scan(ctx, options, catalog.UpgradePOP3)
}
func ScanLDAP(ctx context.Context, options Options) Observation {
	return scan(ctx, options, catalog.UpgradeLDAP)
}
func ScanPGSQL(ctx context.Context, options Options) Observation {
	return scan(ctx, options, catalog.UpgradePGSQL)
}
func ScanMySQL(ctx context.Context, options Options) Observation {
	return scan(ctx, options, catalog.UpgradeMySQL)
}

func scan(ctx context.Context, options Options, protocol catalog.UpgradeProtocol) Observation {
	return scanWithDial(ctx, options, protocol, options.Dial)
}

func scanWithDial(ctx context.Context, options Options, protocol catalog.UpgradeProtocol, dialer func(context.Context) (net.Conn, error)) Observation {
	if options.Timeout <= 0 {
		options.Timeout = 10 * time.Second
	}
	if options.MinInterval < 0 {
		options.MinInterval = 0
	}
	out := Observation{Protocol: protocol, Outcome: OfferInconclusive, EHLOExtensions: []string{}, Capabilities: []string{}}
	firstSession := true
	probeCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	parseError := false
	strictPreludeError := false
	dial := func(dialCtx context.Context) (net.Conn, error) {
		isFirstSession := firstSession
		var connection net.Conn
		var err error
		if dialer != nil {
			connection, err = dialer(dialCtx)
		} else {
			connection, err = (&net.Dialer{}).DialContext(dialCtx, string(catalog.NetworkTCP), options.Address)
		}
		if err != nil {
			return nil, err
		}
		if deadline, ok := dialCtx.Deadline(); ok {
			_ = connection.SetDeadline(deadline)
		} else {
			_ = connection.SetDeadline(time.Now().Add(options.Timeout))
		}
		var outcome preludeOutcome
		outcome, err = upgradePrelude(connection, protocol)
		if firstSession {
			out.Greeting = outcome.greeting
			out.EHLOExtensions = outcome.extensions
			out.Capabilities = outcome.capabilities
			out.LDAPResultCode = outcome.ldapResultCode
			out.PGSQLResponse = outcome.pgsqlResponse
			if outcome.offered {
				out.Outcome = OfferYes
				out.Offered = true
			}
			firstSession = false
		}
		if err != nil {
			if isPreludeParseError(err) {
				parseError = true
				strictPreludeError = true
				out.ErrorStage = codes.StagePrelude
				cancel()
			}
			_ = connection.Close()
			if errors.Is(err, errNoSTARTTLS) {
				if isFirstSession {
					out.Outcome = OfferNo
				} else if out.ErrorCode == codes.CodeUnset {
					out.ErrorCode = codes.CodeProtocol
					if strictPrelude(protocol) {
						out.ErrorStage = codes.StagePrelude
					}
				}
				if strictPrelude(protocol) && !isFirstSession {
					strictPreludeError = true
					cancel()
				}
				return nil, err
			}
			if strictPrelude(protocol) {
				strictPreludeError = true
				cancel()
			}
			if !errors.Is(err, errNoSTARTTLS) && out.ErrorCode == codes.CodeUnset {
				out.ErrorCode = classifyPreludeError(err)
				out.ErrorStage = codes.StagePrelude
			}
			return nil, err
		}
		return connection, nil
	}
	tlsObservation := tlsprobe.Scan(probeCtx, tlsprobe.Options{Address: options.Address, SNI: options.SNI, Timeout: options.Timeout, MinInterval: options.MinInterval, Dial: dial})
	if parseError {
		out.Outcome = OfferInconclusive
		out.ErrorCode = codes.CodeParseError
		out.ErrorStage = codes.StagePrelude
		return out
	}
	if strictPreludeError {
		if out.Offered && tlsObservation.Baseline.Result == tlsprobe.Accepted {
			out.Outcome = OfferYes
			out.TLS = &tlsObservation
		} else {
			out.Outcome = OfferInconclusive
		}
		return out
	}
	out.TLS = &tlsObservation
	if out.Outcome == OfferNo {
		out.ErrorCode = codes.CodeUnset
		return out
	}
	if tlsObservation.Baseline.Result != tlsprobe.Accepted {
		out.Outcome = OfferInconclusive
		out.ErrorCode = tlsObservation.ErrorCode
		out.ErrorStage = codes.StageSTARTTLS
		if out.ErrorCode == codes.CodeUnset {
			out.ErrorCode = codes.CodeProtocol
		}
		return out
	}
	return out
}

func classifyPreludeError(err error) codes.ErrorCode {
	if isPreludeParseError(err) {
		return codes.CodeParseError
	}
	var networkError net.Error
	if errors.As(err, &networkError) && networkError.Timeout() {
		return codes.CodeTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return codes.CodeTimeout
	}
	var dnsError *net.DNSError
	if errors.As(err, &dnsError) {
		return codes.CodeDNS
	}
	return codes.CodeProtocol
}

type preludeOutcome struct {
	greeting       string
	extensions     []string
	capabilities   []string
	offered        bool
	ldapResultCode ldap.ResultCode
	pgsqlResponse  pgwire.SSLResponse
}

func upgradePrelude(connection net.Conn, protocol catalog.UpgradeProtocol) (preludeOutcome, error) {
	switch protocol {
	case catalog.UpgradeSMTP:
		return smtpPrelude(connection)
	case catalog.UpgradeIMAP:
		return imapPrelude(connection)
	case catalog.UpgradePOP3:
		return pop3Prelude(connection)
	case catalog.UpgradeLDAP:
		return ldapPrelude(connection)
	case catalog.UpgradePGSQL:
		return pgsqlPrelude(connection)
	case catalog.UpgradeMySQL:
		return mysqlPrelude(connection)
	default:
		return preludeOutcome{}, errors.New("unsupported STARTTLS protocol")
	}
}

func isPreludeParseError(err error) bool {
	return errors.Is(err, errPreludeParse)
}

func strictPrelude(protocol catalog.UpgradeProtocol) bool {
	switch protocol {
	case catalog.UpgradePOP3, catalog.UpgradeLDAP, catalog.UpgradePGSQL, catalog.UpgradeMySQL:
		return true
	default:
		return false
	}
}

var errPreludeParse = errors.New("prelude input is malformed or exceeds a cap")

func smtpPrelude(connection net.Conn) (outcome preludeOutcome, err error) {
	reader := newLineReader(connection)
	cleanExit := false
	defer func() {
		if !cleanExit {
			bestEffortCommand(connection, string(smtpCommandQUIT))
		}
	}()
	greeting, err := readSMTPReply(reader)
	if err != nil {
		return outcome, err
	}
	outcome.greeting = greeting.lines[len(greeting.lines)-1]
	if greeting.code != smtpReply220 {
		return outcome, errors.New("SMTP greeting did not return 220")
	}
	if err = writeCommand(connection, string(smtpCommandEHLO)); err != nil {
		return outcome, err
	}
	reply, err := readSMTPReply(reader)
	if err != nil {
		return outcome, err
	}
	if reply.code != smtpReply250 {
		return outcome, fmt.Errorf("SMTP EHLO refused with %d", reply.code)
	}
	outcome.extensions = smtpExtensions(reply)
	if !hasSMTPStartTLS(outcome.extensions) {
		bestEffortCommand(connection, string(smtpCommandQUIT))
		cleanExit = true
		return outcome, errNoSTARTTLS
	}
	outcome.offered = true
	if err = writeCommand(connection, string(smtpCommandSTARTTLS)); err != nil {
		return outcome, err
	}
	startReply, readErr := readSMTPReply(reader)
	if readErr != nil {
		return outcome, readErr
	}
	if startReply.code != smtpReply220 {
		return outcome, errors.New("SMTP STARTTLS was not accepted")
	}
	if reader.buffered() > 0 {
		return outcome, errors.New("plaintext followed SMTP STARTTLS response")
	}
	cleanExit = true
	return outcome, nil
}

func imapPrelude(connection net.Conn) (outcome preludeOutcome, err error) {
	reader := newLineReader(connection)
	logout := string(imapTagA001) + " " + string(imapCommandLOGOUT) + "\r\n"
	cleanExit := false
	defer func() {
		if !cleanExit {
			bestEffortCommand(connection, logout)
		}
	}()
	greeting, err := reader.read()
	if err != nil {
		return outcome, err
	}
	outcome.greeting = greeting
	switch parseIMAPGreeting(greeting) {
	case IMAPGreetingPREAUTH:
		bestEffortCommand(connection, logout)
		cleanExit = true
		return outcome, errors.New("IMAP server greeted in PREAUTH state")
	case IMAPGreetingUnknown:
		return outcome, errors.New("invalid IMAP greeting")
	}
	if err = writeCommand(connection, string(imapTagA001)+" "+string(imapCommandCAPABILITY)+"\r\n"); err != nil {
		return outcome, err
	}
	var lines int
	completed := false
	starttlsCapability := false
	for lines < maxReplyLines {
		var line string
		line, err = reader.read()
		if err != nil {
			return outcome, err
		}
		lines++
		if imapLineHasStartTLS(line) {
			starttlsCapability = true
		}
		remaining := maxIMAPCapabilities - len(outcome.capabilities)
		outcome.capabilities = append(outcome.capabilities, imapCapabilities(line, remaining)...)
		if imapTaggedOK(line, imapTagA001) {
			completed = true
			break
		}
		if imapTaggedFailure(line, imapTagA001) {
			return outcome, errors.New("IMAP CAPABILITY was rejected")
		}
	}
	if !completed {
		return outcome, errTooManyLines
	}
	if !starttlsCapability {
		bestEffortCommand(connection, string(imapTagA002)+" "+string(imapCommandLOGOUT)+"\r\n")
		cleanExit = true
		return outcome, errNoSTARTTLS
	}
	outcome.offered = true
	logout = string(imapTagA003) + " " + string(imapCommandLOGOUT) + "\r\n"
	if err = writeCommand(connection, string(imapTagA002)+" "+string(imapCommandSTARTTLS)+"\r\n"); err != nil {
		return outcome, err
	}
	line, err := readIMAPTaggedReply(reader, imapTagA002)
	if err != nil {
		return outcome, err
	}
	if !imapTaggedOK(line, imapTagA002) {
		return outcome, errors.New("IMAP STARTTLS was not accepted")
	}
	if reader.buffered() > 0 {
		return outcome, errors.New("plaintext followed IMAP STARTTLS response")
	}
	cleanExit = true
	return outcome, nil
}

func readIMAPTaggedReply(reader *lineReader, tag IMAPTag) (string, error) {
	for range maxReplyLines {
		line, err := reader.read()
		if err != nil {
			return "", err
		}
		if imapTaggedOK(line, tag) || imapTaggedFailure(line, tag) {
			return line, nil
		}
	}
	return "", errTooManyLines
}

func writeCommand(connection net.Conn, command string) error {
	_, err := connection.Write([]byte(command))
	return err
}

func bestEffortCommand(connection net.Conn, command string) {
	_ = connection.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
	_, _ = connection.Write([]byte(command))
}
