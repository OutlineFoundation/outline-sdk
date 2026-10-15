// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package stun

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// Error codes a Binding server returns. RFC 8489 splits the code into a class
// (the hundreds digit) and a number.
const (
	// CodeUnknownAttribute is returned when a request carries a
	// comprehension-required attribute the server does not understand.
	CodeUnknownAttribute = 420
	// CodeBadRequest is returned when a request is malformed.
	CodeBadRequest = 400
	// CodeServerError is returned when the server cannot complete the request.
	CodeServerError = 500
)

// AppendErrorCode adds an ERROR-CODE attribute. The reason phrase is advisory
// and may be empty.
func (m *Message) AppendErrorCode(code int, reason string) error {
	if code < 300 || code > 699 {
		return fmt.Errorf("stun: error code %d out of range", code)
	}

	value := make([]byte, 4, 4+len(reason))
	value[2] = byte(code / 100)
	value[3] = byte(code % 100)
	value = append(value, reason...)

	m.Add(AttrErrorCode, value)

	return nil
}

// ErrorCode returns the code and reason phrase in the ERROR-CODE attribute.
func (m *Message) ErrorCode() (code int, reason string, err error) {
	value, ok := m.Get(AttrErrorCode)
	if !ok {
		return 0, "", errors.New("stun: no ERROR-CODE attribute")
	}

	if len(value) < 4 {
		return 0, "", errors.New("stun: ERROR-CODE attribute too short")
	}

	// The class is the low three bits; the rest of that byte is reserved.
	class, number := int(value[2]&0x07), int(value[3])
	if class < 3 || class > 6 || number > 99 {
		return 0, "", fmt.Errorf("stun: ERROR-CODE class %d number %d out of range", class, number)
	}

	return class*100 + number, string(value[4:]), nil
}

// AppendUnknownAttributes adds an UNKNOWN-ATTRIBUTES attribute listing the
// comprehension-required attribute types the server did not understand. It
// accompanies a 420 error response.
func (m *Message) AppendUnknownAttributes(types []AttrType) {
	value := make([]byte, 2*len(types))
	for i, t := range types {
		binary.BigEndian.PutUint16(value[2*i:], uint16(t))
	}

	m.Add(AttrUnknownAttributes, value)
}

// UnknownAttributes returns the types listed in the UNKNOWN-ATTRIBUTES
// attribute, and whether one was present.
func (m *Message) UnknownAttributes() ([]AttrType, bool) {
	value, ok := m.Get(AttrUnknownAttributes)
	if !ok {
		return nil, false
	}

	types := make([]AttrType, 0, len(value)/2)
	for i := 0; i+1 < len(value); i += 2 {
		types = append(types, AttrType(binary.BigEndian.Uint16(value[i:])))
	}

	return types, true
}
