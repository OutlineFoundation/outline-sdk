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
	"testing"

	"github.com/stretchr/testify/require"
)

func TestErrorCodeRoundTrip(t *testing.T) {
	m := Message{Type: BindingErrorResponse}
	require.NoError(t, m.AppendErrorCode(CodeUnknownAttribute, "Unknown Attribute"))
	m.AppendUnknownAttributes([]AttrType{0x0042, 0x0043})

	data, err := m.MarshalBinary()
	require.NoError(t, err)

	var got Message
	require.NoError(t, got.UnmarshalBinary(data))

	code, reason, err := got.ErrorCode()
	require.NoError(t, err)
	require.Equal(t, CodeUnknownAttribute, code)
	require.Equal(t, "Unknown Attribute", reason)

	types, ok := got.UnknownAttributes()
	require.True(t, ok)
	require.Equal(t, []AttrType{0x0042, 0x0043}, types)
}

func TestErrorCodeRange(t *testing.T) {
	var m Message
	require.Error(t, m.AppendErrorCode(200, ""))
	require.Error(t, m.AppendErrorCode(700, ""))
	require.NoError(t, m.AppendErrorCode(CodeServerError, ""))
}

func TestErrorCodeMissing(t *testing.T) {
	var m Message
	_, _, err := m.ErrorCode()
	require.Error(t, err)
	_, ok := m.UnknownAttributes()
	require.False(t, ok)
}

func TestErrorCodeDecodeIgnoresReservedBitsAndChecksRange(t *testing.T) {
	// Reserved bits set above the class must not change the code.
	m := Message{Type: BindingErrorResponse}
	m.Add(AttrErrorCode, []byte{0xff, 0xff, 0xfc, 20})
	code, _, err := m.ErrorCode()
	require.NoError(t, err)
	require.Equal(t, CodeUnknownAttribute, code)

	for _, value := range [][]byte{
		{0, 0, 4, 100}, // number above 99
		{0, 0, 2, 0},   // class below 3
		{0, 0, 7, 0},   // class above 6
	} {
		m := Message{Type: BindingErrorResponse}
		m.Add(AttrErrorCode, value)
		_, _, err := m.ErrorCode()
		require.Error(t, err, "%v", value)
	}
}
