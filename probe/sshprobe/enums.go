// SPDX-License-Identifier: Apache-2.0

package sshprobe

import "fmt"

type SelectionKey string
type ClientProfile string

const (
	SelectionClientProfile          SelectionKey  = "clientProfile"
	SelectionKEX                    SelectionKey  = "kex"
	ClientProfileOpenSSH106Defaults ClientProfile = "openssh-10.6-defaults"
)

func ParseSelectionKey(raw string) (SelectionKey, error) {
	value := SelectionKey(raw)
	switch value {
	case SelectionClientProfile, SelectionKEX:
		return value, nil
	default:
		return "", fmt.Errorf("unknown selection key %q", raw)
	}
}
func (value *SelectionKey) UnmarshalText(data []byte) error {
	parsed, err := ParseSelectionKey(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}
func ParseClientProfile(raw string) (ClientProfile, error) {
	value := ClientProfile(raw)
	if value == ClientProfileOpenSSH106Defaults {
		return value, nil
	}
	return "", fmt.Errorf("unknown client profile %q", raw)
}
func (value *ClientProfile) UnmarshalText(data []byte) error {
	parsed, err := ParseClientProfile(string(data))
	if err == nil {
		*value = parsed
	}
	return err
}
