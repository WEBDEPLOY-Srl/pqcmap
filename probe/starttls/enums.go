// SPDX-License-Identifier: Apache-2.0

package starttls

type OfferOutcome string
type SMTPReplyCode int
type IMAPGreeting string
type CapabilityName string
type SMTPCommand string
type IMAPTag string
type IMAPCommand string
type IMAPStatus string
type IMAPResponsePrefix string
type IMAPResponseKeyword string

const (
	OfferYes          OfferOutcome = "yes"
	OfferNo           OfferOutcome = "no"
	OfferInconclusive OfferOutcome = "inconclusive"
)

const (
	IMAPGreetingOK      IMAPGreeting = "ok"
	IMAPGreetingPREAUTH IMAPGreeting = "preauth"
	IMAPGreetingUnknown IMAPGreeting = "unknown"
)

const (
	smtpReply220 SMTPReplyCode = 220
	smtpReply250 SMTPReplyCode = 250
)

const (
	smtpCommandEHLO     SMTPCommand = "EHLO pqcmap.invalid\r\n"
	smtpCommandSTARTTLS SMTPCommand = "STARTTLS\r\n"
	smtpCommandQUIT     SMTPCommand = "QUIT\r\n"
)

const (
	imapTagA001 IMAPTag = "a001"
	imapTagA002 IMAPTag = "a002"
	imapTagA003 IMAPTag = "a003"
)

const (
	imapCommandCAPABILITY IMAPCommand = "CAPABILITY"
	imapCommandSTARTTLS   IMAPCommand = "STARTTLS"
	imapCommandLOGOUT     IMAPCommand = "LOGOUT"
)

const (
	imapResponseUntagged   IMAPResponsePrefix  = "*"
	imapResponseOK         IMAPStatus          = "OK"
	imapResponsePREAUTH    IMAPStatus          = "PREAUTH"
	imapResponseCapability IMAPResponseKeyword = "CAPABILITY"
)

const CapabilitySTARTTLS CapabilityName = "STARTTLS"
