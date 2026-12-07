// SPDX-License-Identifier: Apache-2.0

package ldap

import (
	"errors"
	"fmt"
	"io"
)

const (
	MaxResponseBytes = 4096
	MaxTLVDepth      = 4
	MaxTLVs          = 32
	MaxResultBytes   = 4
	MaxLengthBytes   = 4
)

var ErrParseError = errors.New("invalid or capped LDAP ExtendedResponse")

type element struct {
	tag      TagNumber
	value    []byte
	children []element
}

// ReadExtendedResponse reads one bounded LDAPMessage response and extracts its result code.
func ReadExtendedResponse(reader io.Reader) (ResultCode, error) {
	var header [2]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return 0, err
	}
	if TagNumber(header[0]) != TagSequence {
		return 0, ErrParseError
	}
	length := uint64(header[1])
	headerBytes := 2
	if header[1]&0x80 != 0 {
		count := int(header[1] & 0x7f)
		if count == 0 || count > MaxLengthBytes {
			return 0, ErrParseError
		}
		var encoded [MaxLengthBytes]byte
		if _, err := io.ReadFull(reader, encoded[:count]); err != nil {
			return 0, err
		}
		if encoded[0] == 0 {
			return 0, ErrParseError
		}
		length = 0
		for _, b := range encoded[:count] {
			length = (length << 8) | uint64(b)
		}
		if length < 128 {
			return 0, ErrParseError
		}
		headerBytes += count
	}
	if length+uint64(headerBytes) > MaxResponseBytes {
		return 0, ErrParseError
	}
	wire := make([]byte, headerBytes+int(length))
	copy(wire, header[:])
	if headerBytes > 2 {
		// The length octets have already been consumed; encode the same definite length canonically.
		encodeLength(wire[2:headerBytes], length)
	}
	if _, err := io.ReadFull(reader, wire[headerBytes:]); err != nil {
		return 0, err
	}
	return ParseExtendedResponse(wire)
}

// ParseExtendedResponse validates one LDAPMessage and returns its resultCode.
func ParseExtendedResponse(wire []byte) (ResultCode, error) {
	if len(wire) == 0 || len(wire) > MaxResponseBytes {
		return 0, ErrParseError
	}
	count := 0
	root, used, err := parseElement(wire, 1, &count)
	if err != nil || used != len(wire) || root.tag != TagSequence || len(root.children) < 2 || len(root.children) > 3 {
		return 0, ErrParseError
	}
	messageID := root.children[0]
	response := root.children[1]
	if messageID.tag != TagInteger || len(messageID.value) != 1 || messageID.value[0] != 1 || response.tag != TagExtendedResponse || len(response.children) < 3 {
		return 0, ErrParseError
	}
	result := response.children[0]
	if result.tag != TagEnumerated || len(result.value) == 0 || len(result.value) > MaxResultBytes || result.value[0]&0x80 != 0 {
		return 0, ErrParseError
	}
	var code uint32
	for _, b := range result.value {
		code = code<<8 | uint32(b)
	}
	if response.children[1].tag != TagOctetString || response.children[2].tag != TagOctetString {
		return 0, ErrParseError
	}
	return ResultCode(code), nil
}

func parseElement(data []byte, depth int, count *int) (element, int, error) {
	if depth > MaxTLVDepth || len(data) < 2 {
		return element{}, 0, ErrParseError
	}
	*count++
	if *count > MaxTLVs {
		return element{}, 0, ErrParseError
	}
	tag := TagNumber(data[0])
	if tag&0x1f == 0x1f {
		return element{}, 0, ErrParseError
	}
	lengthByte := data[1]
	index := 2
	var length uint64
	if lengthByte&0x80 == 0 {
		length = uint64(lengthByte)
	} else {
		lengthBytes := int(lengthByte & 0x7f)
		if lengthBytes == 0 || lengthBytes > MaxLengthBytes || len(data) < index+lengthBytes || data[index] == 0 {
			return element{}, 0, ErrParseError
		}
		for _, b := range data[index : index+lengthBytes] {
			length = length<<8 | uint64(b)
		}
		if length < 128 {
			return element{}, 0, ErrParseError
		}
		index += lengthBytes
	}
	if length > uint64(len(data)-index) {
		return element{}, 0, ErrParseError
	}
	end := index + int(length)
	item := element{tag: tag, value: data[index:end]}
	if tag&0x20 != 0 {
		for childOffset := index; childOffset < end; {
			child, used, err := parseElement(data[childOffset:end], depth+1, count)
			if err != nil || used == 0 {
				return element{}, 0, ErrParseError
			}
			item.children = append(item.children, child)
			childOffset += used
		}
		if len(item.children) > 0 {
			item.value = nil
		}
	}
	return item, end, nil
}

func encodeLength(dst []byte, length uint64) {
	for i := len(dst) - 1; i >= 0; i-- {
		dst[i] = byte(length)
		length >>= 8
	}
}

func ValidateResultLength(n int) error {
	if n < 1 || n > MaxResultBytes {
		return fmt.Errorf("%w: resultCode integer cap %d", ErrParseError, MaxResultBytes)
	}
	return nil
}
