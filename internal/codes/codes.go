// SPDX-License-Identifier: Apache-2.0

package codes

import "fmt"

type ErrorCode string
type ErrorStage string

const (
	CodeUnset            ErrorCode = ""
	CodeDNS              ErrorCode = "dns"
	CodeConnectRefused   ErrorCode = "connect_refused"
	CodeTimeout          ErrorCode = "timeout"
	CodeTLSAlert         ErrorCode = "tls_alert"
	CodeSNIRejected      ErrorCode = "sni_rejected"
	CodeProtocol         ErrorCode = "protocol"
	CodeBannerInvalid    ErrorCode = "banner_invalid"
	CodeKEXINITInvalid   ErrorCode = "kexinit_invalid"
	CodePermissionDenied ErrorCode = "permission_denied"
	CodeParseError       ErrorCode = "parse_error"
	CodeExecFailed       ErrorCode = "exec_failed"
	CodeNotFound         ErrorCode = "not_found"
	CodeUnsupported      ErrorCode = "unsupported"
)

const (
	StageUnset    ErrorStage = ""
	StageBaseline ErrorStage = "baseline"
	StageTLSGroup ErrorStage = "tls_group"
	StageTLS12    ErrorStage = "tls12"
	StageSSH      ErrorStage = "ssh"
	StageSTARTTLS ErrorStage = "starttls"
	StagePrelude  ErrorStage = "prelude"
	StageDNS      ErrorStage = "dns"
	StageQUIC     ErrorStage = "quic"
	StageInternal ErrorStage = "internal"
	// StageAudit marks errors of the local configuration audits.
	StageAudit ErrorStage = "audit"
)

func ParseErrorCode(raw string) (ErrorCode, error) {
	code := ErrorCode(raw)
	switch code {
	case CodeDNS, CodeConnectRefused, CodeTimeout, CodeTLSAlert, CodeSNIRejected, CodeProtocol, CodeBannerInvalid, CodeKEXINITInvalid, CodePermissionDenied, CodeParseError, CodeExecFailed, CodeNotFound, CodeUnsupported:
		return code, nil
	default:
		return "", fmt.Errorf("unknown error code %q", raw)
	}
}
func (code *ErrorCode) UnmarshalText(data []byte) error {
	parsed, err := ParseErrorCode(string(data))
	if err == nil {
		*code = parsed
	}
	return err
}

func ParseErrorStage(raw string) (ErrorStage, error) {
	stage := ErrorStage(raw)
	switch stage {
	case StageBaseline, StageTLSGroup, StageTLS12, StageSSH, StageSTARTTLS, StagePrelude, StageDNS, StageQUIC, StageInternal, StageAudit:
		return stage, nil
	default:
		return "", fmt.Errorf("unknown error stage %q", raw)
	}
}
func (stage *ErrorStage) UnmarshalText(data []byte) error {
	parsed, err := ParseErrorStage(string(data))
	if err == nil {
		*stage = parsed
	}
	return err
}
