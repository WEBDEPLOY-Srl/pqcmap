// SPDX-License-Identifier: Apache-2.0

package mysql

import "fmt"

type CapabilityFlag uint32
type Capability string

const (
	ClientProtocol41 CapabilityFlag = 0x00000200
	ClientSSL        CapabilityFlag = 0x00000800
)

const CapabilityClientSSL Capability = "CLIENT_SSL"

func ParseCapabilityFlag(raw string) (CapabilityFlag, error) {
	switch raw {
	case "CLIENT_PROTOCOL_41":
		return ClientProtocol41, nil
	case string(CapabilityClientSSL):
		return ClientSSL, nil
	default:
		return 0, fmt.Errorf("unknown MySQL capability flag %q", raw)
	}
}

func (value *CapabilityFlag) UnmarshalText(data []byte) error {
	parsed, err := ParseCapabilityFlag(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

func ParseCapability(raw string) (Capability, error) {
	value := Capability(raw)
	if value == CapabilityClientSSL {
		return value, nil
	}
	return "", fmt.Errorf("unknown MySQL capability %q", raw)
}

func (value *Capability) UnmarshalText(data []byte) error {
	parsed, err := ParseCapability(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}

func HasCapability(flags, flag CapabilityFlag) bool { return flags&flag != 0 }
