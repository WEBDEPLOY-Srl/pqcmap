// SPDX-License-Identifier: Apache-2.0

package pop3

import "fmt"

type Response string
type Command string
type Capability string

const (
	ResponseOK  Response = "+OK"
	ResponseERR Response = "-ERR"
)

const (
	CommandCAPA Command = "CAPA\r\n"
	CommandSTLS Command = "STLS\r\n"
	CommandQUIT Command = "QUIT\r\n"
)

const CapabilitySTLS Capability = "STLS"

func ParseResponseType(raw string) (Response, error) {
	value := Response(raw)
	switch value {
	case ResponseOK, ResponseERR:
		return value, nil
	default:
		return "", fmt.Errorf("unknown POP3 response %q", raw)
	}
}

func (value *Response) UnmarshalText(data []byte) error {
	parsed, err := ParseResponseType(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

func ParseCommand(raw string) (Command, error) {
	value := Command(raw)
	switch value {
	case CommandCAPA, CommandSTLS, CommandQUIT:
		return value, nil
	default:
		return "", fmt.Errorf("unknown POP3 command %q", raw)
	}
}

func (value *Command) UnmarshalText(data []byte) error {
	parsed, err := ParseCommand(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

func ParseCapability(raw string) (Capability, error) {
	value := Capability(raw)
	if value == CapabilitySTLS {
		return value, nil
	}
	return "", fmt.Errorf("unknown POP3 capability %q", raw)
}

func (value *Capability) UnmarshalText(data []byte) error {
	parsed, err := ParseCapability(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}
