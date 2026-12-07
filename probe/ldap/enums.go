// SPDX-License-Identifier: Apache-2.0

package ldap

import "fmt"
import "strconv"

type TagNumber byte
type ResultCode uint32

const (
	TagSequence         TagNumber = 0x30
	TagInteger          TagNumber = 0x02
	TagEnumerated       TagNumber = 0x0a
	TagOctetString      TagNumber = 0x04
	TagExtendedResponse TagNumber = 0x78
)

const (
	ResultSuccess                   ResultCode = 0
	ResultOperationsError           ResultCode = 1
	ResultProtocolError             ResultCode = 2
	ResultTimeLimitExceeded         ResultCode = 3
	ResultSizeLimitExceeded         ResultCode = 4
	ResultCompareFalse              ResultCode = 5
	ResultCompareTrue               ResultCode = 6
	ResultAuthMethodNotSupported    ResultCode = 7
	ResultStrongAuthRequired        ResultCode = 8
	ResultReferral                  ResultCode = 10
	ResultAdminLimitExceeded        ResultCode = 11
	ResultUnavailableCriticalExt    ResultCode = 12
	ResultConfidentialityRequired   ResultCode = 13
	ResultSASLBindInProgress        ResultCode = 14
	ResultNoSuchAttribute           ResultCode = 16
	ResultUndefinedAttributeType    ResultCode = 17
	ResultInappropriateMatching     ResultCode = 18
	ResultConstraintViolation       ResultCode = 19
	ResultAttributeOrValueExists    ResultCode = 20
	ResultInvalidAttributeSyntax    ResultCode = 21
	ResultNoSuchObject              ResultCode = 32
	ResultAliasProblem              ResultCode = 33
	ResultInvalidDNSyntax           ResultCode = 34
	ResultAliasDereferencingProblem ResultCode = 36
	ResultInappropriateAuth         ResultCode = 48
	ResultInvalidCredentials        ResultCode = 49
	ResultInsufficientAccess        ResultCode = 50
	ResultBusy                      ResultCode = 51
	ResultUnavailable               ResultCode = 52
	ResultUnwillingToPerform        ResultCode = 53
	ResultLoopDetect                ResultCode = 54
	ResultNamingViolation           ResultCode = 64
	ResultObjectClassViolation      ResultCode = 65
	ResultNotAllowedOnNonLeaf       ResultCode = 66
	ResultNotAllowedOnRDN           ResultCode = 67
	ResultEntryAlreadyExists        ResultCode = 68
	ResultObjectClassModsProhibited ResultCode = 69
	ResultAffectsMultipleDSAs       ResultCode = 71
	ResultOther                     ResultCode = 80
)

const (
	StartTLSRequestWire = "\x30\x1d\x02\x01\x01\x77\x18\x80\x16" + "1.3.6.1.4.1.1466.20037"
	UnbindRequestWire   = "\x30\x05\x02\x01\x02\x42\x00"
)

func ParseTagNumber(raw string) (TagNumber, error) {
	parsed, err := strconv.ParseUint(raw, 0, 8)
	if err != nil {
		return 0, fmt.Errorf("invalid LDAP tag number %q", raw)
	}
	value := TagNumber(parsed)
	switch value {
	case TagSequence, TagInteger, TagEnumerated, TagOctetString, TagExtendedResponse:
		return value, nil
	default:
		return 0, fmt.Errorf("unknown LDAP tag number %#x", parsed)
	}
}

func (value *TagNumber) UnmarshalText(data []byte) error {
	parsed, err := ParseTagNumber(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

func ParseResultCode(raw string) (ResultCode, error) {
	parsed, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("invalid LDAP result code %q", raw)
	}
	value := ResultCode(parsed)
	switch value {
	case ResultSuccess, ResultOperationsError, ResultProtocolError, ResultTimeLimitExceeded, ResultSizeLimitExceeded, ResultCompareFalse, ResultCompareTrue, ResultAuthMethodNotSupported, ResultStrongAuthRequired, ResultReferral, ResultAdminLimitExceeded, ResultUnavailableCriticalExt, ResultConfidentialityRequired, ResultSASLBindInProgress, ResultNoSuchAttribute, ResultUndefinedAttributeType, ResultInappropriateMatching, ResultConstraintViolation, ResultAttributeOrValueExists, ResultInvalidAttributeSyntax, ResultNoSuchObject, ResultAliasProblem, ResultInvalidDNSyntax, ResultAliasDereferencingProblem, ResultInappropriateAuth, ResultInvalidCredentials, ResultInsufficientAccess, ResultBusy, ResultUnavailable, ResultUnwillingToPerform, ResultLoopDetect, ResultNamingViolation, ResultObjectClassViolation, ResultNotAllowedOnNonLeaf, ResultNotAllowedOnRDN, ResultEntryAlreadyExists, ResultObjectClassModsProhibited, ResultAffectsMultipleDSAs, ResultOther:
		return value, nil
	default:
		return 0, fmt.Errorf("unknown LDAP result code %d", parsed)
	}
}

func (value *ResultCode) UnmarshalText(data []byte) error {
	parsed, err := ParseResultCode(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}
