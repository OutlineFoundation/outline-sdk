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
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestComprehensionOptional(t *testing.T) {
	require.False(t, AttrXORMappedAddress.ComprehensionOptional())
	require.False(t, AttrType(0x7fff).ComprehensionOptional())
	require.True(t, AttrType(0x8000).ComprehensionOptional())
	require.True(t, AttrFingerprint.ComprehensionOptional())
}

func TestMarshalHeader(t *testing.T) {
	m := Message{Type: BindingRequest}
	m.TransactionID = [TransactionIDSize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

	data, err := m.MarshalBinary()
	require.NoError(t, err)
	require.Len(t, data, HeaderSize)
	require.Equal(t, uint16(0x0001), binary.BigEndian.Uint16(data[0:2]))
	require.Equal(t, uint16(0), binary.BigEndian.Uint16(data[2:4]), "empty body")
	require.Equal(t, MagicCookie, binary.BigEndian.Uint32(data[4:8]))
	require.Equal(t, m.TransactionID[:], data[8:20])
}

func TestAttributePadding(t *testing.T) {
	for _, valueLen := range []int{0, 1, 2, 3, 4, 5, 17} {
		m := Message{Type: BindingRequest}
		m.Add(AttrType(0x8aaa), make([]byte, valueLen))

		data, err := m.MarshalBinary()
		require.NoError(t, err)
		require.Zero(t, len(data)%4, "message must be a multiple of 4 bytes")

		bodyLen := int(binary.BigEndian.Uint16(data[2:4]))
		require.Equal(t, len(data)-HeaderSize, bodyLen)
		require.Equal(t, uint16(valueLen), binary.BigEndian.Uint16(data[22:24]),
			"length field holds the unpadded length")

		var got Message
		require.NoError(t, got.UnmarshalBinary(data))
		value, ok := got.Get(AttrType(0x8aaa))
		require.True(t, ok)
		require.Len(t, value, valueLen, "padding is dropped on unmarshal")
	}
}

func TestRoundTripPreservesAttributeOrder(t *testing.T) {
	txID, err := NewTransactionID()
	require.NoError(t, err)
	m := Message{Type: BindingSuccessResponse, TransactionID: txID}
	require.NoError(t, m.AppendXORMappedAddress(netip.MustParseAddrPort("203.0.113.9:51234")))
	m.Add(AttrSoftware, []byte("test"))
	m.Add(AttrType(0x8aaa), []byte("covert"))

	data, err := m.MarshalBinary()
	require.NoError(t, err)

	var got Message
	require.NoError(t, got.UnmarshalBinary(data))
	require.Equal(t, m.Type, got.Type)
	require.Equal(t, m.TransactionID, got.TransactionID)
	require.Equal(t, []AttrType{AttrXORMappedAddress, AttrSoftware, AttrType(0x8aaa)},
		[]AttrType{got.Attributes[0].Type, got.Attributes[1].Type, got.Attributes[2].Type})
}

func TestXORMappedAddress(t *testing.T) {
	for _, addr := range []string{"203.0.113.9:51234", "[2001:db8::1]:3478", "[::1]:1"} {
		want := netip.MustParseAddrPort(addr)
		txID, err := NewTransactionID()
		require.NoError(t, err)

		m := Message{Type: BindingSuccessResponse, TransactionID: txID}
		require.NoError(t, m.AppendXORMappedAddress(want))
		data, err := m.MarshalBinary()
		require.NoError(t, err)

		var got Message
		require.NoError(t, got.UnmarshalBinary(data))
		gotAddr, err := got.XORMappedAddress()
		require.NoError(t, err)
		require.Equal(t, want, gotAddr, addr)
	}
}

// TestXORMappedAddressIsObfuscated checks that the address does not appear in
// the clear, which is the whole point of XOR-MAPPED-ADDRESS.
func TestXORMappedAddressIsObfuscated(t *testing.T) {
	txID, err := NewTransactionID()
	require.NoError(t, err)
	m := Message{Type: BindingSuccessResponse, TransactionID: txID}
	require.NoError(t, m.AppendXORMappedAddress(netip.MustParseAddrPort("203.0.113.9:51234")))

	data, err := m.MarshalBinary()
	require.NoError(t, err)
	require.NotContains(t, string(data), string([]byte{203, 0, 113, 9}))
}

func TestFingerprint(t *testing.T) {
	m := Message{Type: BindingRequest, Fingerprint: true}
	m.Add(AttrSoftware, []byte("test"))

	data, err := m.MarshalBinary()
	require.NoError(t, err)
	require.Equal(t, uint16(AttrFingerprint), binary.BigEndian.Uint16(data[len(data)-8:len(data)-6]),
		"FINGERPRINT must be the last attribute")

	var got Message
	require.NoError(t, got.UnmarshalBinary(data))
	require.True(t, got.Fingerprint)
	require.Len(t, got.Attributes, 1, "FINGERPRINT is reported through the field, not Attributes")

	data[len(data)-1] ^= 0xff
	require.ErrorIs(t, got.UnmarshalBinary(data), ErrFingerprint)
}

func TestAddingFingerprintAttributeIsRejected(t *testing.T) {
	m := Message{Type: BindingRequest}
	m.Add(AttrFingerprint, []byte{0, 0, 0, 0})
	_, err := m.MarshalBinary()
	require.Error(t, err)
}

func TestUnmarshalRejectsMalformed(t *testing.T) {
	valid := Message{Type: BindingRequest, Fingerprint: true}
	valid.Add(AttrSoftware, []byte("test"))
	data, err := valid.MarshalBinary()
	require.NoError(t, err)

	t.Run("short", func(t *testing.T) {
		var m Message
		require.ErrorIs(t, m.UnmarshalBinary(data[:HeaderSize-1]), ErrShortMessage)
	})
	t.Run("cookie", func(t *testing.T) {
		bad := append([]byte(nil), data...)
		bad[4] ^= 0xff
		var m Message
		require.ErrorIs(t, m.UnmarshalBinary(bad), ErrMagicCookie)
	})
	t.Run("length not multiple of 4", func(t *testing.T) {
		bad := append([]byte(nil), data...)
		binary.BigEndian.PutUint16(bad[2:4], 5)
		var m Message
		require.ErrorIs(t, m.UnmarshalBinary(bad), ErrMessageLength)
	})
	t.Run("length past end", func(t *testing.T) {
		bad := append([]byte(nil), data...)
		binary.BigEndian.PutUint16(bad[2:4], uint16(len(bad)))
		var m Message
		require.ErrorIs(t, m.UnmarshalBinary(bad), ErrMessageLength)
	})
	t.Run("attribute past end", func(t *testing.T) {
		m := Message{Type: BindingRequest}
		m.Add(AttrSoftware, []byte("test"))
		raw, err := m.MarshalBinary()
		require.NoError(t, err)
		binary.BigEndian.PutUint16(raw[22:24], 0xfff0)
		var got Message
		require.ErrorIs(t, got.UnmarshalBinary(raw), ErrAttrLength)
	})
}

// TestUnmarshalIgnoresTrailingBytes documents that a datagram may carry more
// than the message, as the length field, not the datagram size, delimits it.
func TestUnmarshalIgnoresTrailingBytes(t *testing.T) {
	m := Message{Type: BindingRequest}
	m.Add(AttrSoftware, []byte("test"))
	data, err := m.MarshalBinary()
	require.NoError(t, err)

	var got Message
	require.NoError(t, got.UnmarshalBinary(append(data, 1, 2, 3)))
	require.Len(t, got.Attributes, 1)
}

func TestMarshalRejectsOversizedBody(t *testing.T) {
	// Each attribute fits its own length field; together they do not fit the
	// message's.
	m := Message{Type: BindingRequest}
	m.Add(AttrType(0x8aaa), make([]byte, 40000))
	m.Add(AttrType(0x8aab), make([]byte, 40000))
	_, err := m.MarshalBinary()
	require.ErrorIs(t, err, ErrMessageTooLong)

	// The largest body that fits, and the fingerprint that pushes it over.
	m = Message{Type: BindingRequest}
	m.Add(AttrType(0x8aaa), make([]byte, maxBodyLength-4))
	data, err := m.MarshalBinary()
	require.NoError(t, err)
	var got Message
	require.NoError(t, got.UnmarshalBinary(data))
	require.Len(t, got.Attributes[0].Value, maxBodyLength-4)

	m.Fingerprint = true
	_, err = m.MarshalBinary()
	require.ErrorIs(t, err, ErrMessageTooLong)
}

func TestLeadingBitsMustBeZero(t *testing.T) {
	m := Message{Type: BindingRequest}
	data, err := m.MarshalBinary()
	require.NoError(t, err)

	for _, bits := range []byte{0x40, 0x80, 0xc0} {
		bad := append([]byte(nil), data...)
		bad[0] |= bits
		var got Message
		require.ErrorIs(t, got.UnmarshalBinary(bad), ErrMessageType)
	}

	m.Type = 0x8001
	_, err = m.MarshalBinary()
	require.ErrorIs(t, err, ErrMessageType)
}

func TestFingerprintMustBeLast(t *testing.T) {
	m := Message{Type: BindingRequest, Fingerprint: true}
	data, err := m.MarshalBinary()
	require.NoError(t, err)

	// Append an attribute after the fingerprint and fix up the length. The
	// fingerprint still matches the bytes before it.
	data = append(data, 0x80, 0x22, 0x00, 0x04, 't', 'e', 's', 't')
	binary.BigEndian.PutUint16(data[2:4], uint16(len(data)-HeaderSize))

	var got Message
	require.ErrorIs(t, got.UnmarshalBinary(data), ErrFingerprint)
}

// The sample request of RFC 5769 section 2.1, and the address its section 2.2
// response maps for the same transaction.
var rfc5769Request = []byte{
	0x00, 0x01, 0x00, 0x58,
	0x21, 0x12, 0xa4, 0x42,
	0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
	0x80, 0x22, 0x00, 0x10, // SOFTWARE
	0x53, 0x54, 0x55, 0x4e, 0x20, 0x74, 0x65, 0x73,
	0x74, 0x20, 0x63, 0x6c, 0x69, 0x65, 0x6e, 0x74,
	0x00, 0x24, 0x00, 0x04, // PRIORITY
	0x6e, 0x00, 0x01, 0xff,
	0x80, 0x29, 0x00, 0x08, // ICE-CONTROLLED
	0x93, 0x2f, 0xf9, 0xb1, 0x51, 0x26, 0x3b, 0x36,
	0x00, 0x06, 0x00, 0x09, // USERNAME
	0x65, 0x76, 0x74, 0x6a, 0x3a, 0x68, 0x36, 0x76, 0x59, 0x20, 0x20, 0x20,
	0x00, 0x08, 0x00, 0x14, // MESSAGE-INTEGRITY
	0x9a, 0xea, 0xa7, 0x0c, 0xbf, 0xd8, 0xcb, 0x56, 0x78, 0x1e,
	0xf2, 0xb5, 0xb2, 0xd3, 0xf2, 0x49, 0xc1, 0xb5, 0x71, 0xa2,
	0x80, 0x28, 0x00, 0x04, // FINGERPRINT
	0xe5, 0x7a, 0x3b, 0xcf,
}

func TestRFC5769Vectors(t *testing.T) {
	var m Message
	require.NoError(t, m.UnmarshalBinary(rfc5769Request), "the sample's FINGERPRINT must verify")
	require.Equal(t, BindingRequest, m.Type)
	require.True(t, m.Fingerprint)
	require.Len(t, m.Attributes, 5)

	software, ok := m.Get(AttrSoftware)
	require.True(t, ok)
	require.Equal(t, "STUN test client", string(software))
	username, ok := m.Get(AttrUsername)
	require.True(t, ok)
	require.Equal(t, "evtj:h6vY", string(username))

	// Re-encoding reproduces the fingerprint, though not the sample's
	// non-zero padding bytes.
	again, err := m.MarshalBinary()
	require.NoError(t, err)
	var reparsed Message
	require.NoError(t, reparsed.UnmarshalBinary(again))
	require.Equal(t, m.Attributes, reparsed.Attributes)

	// Section 2.2: 192.0.2.1:32853 under the same transaction ID.
	resp := Message{Type: BindingSuccessResponse, TransactionID: m.TransactionID}
	require.NoError(t, resp.AppendXORMappedAddress(netip.MustParseAddrPort("192.0.2.1:32853")))
	value, _ := resp.Get(AttrXORMappedAddress)
	require.Equal(t, []byte{0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43}, value)

	// Section 2.3: [2001:db8:1234:5678:11:2233:4455:6677]:32853.
	resp = Message{Type: BindingSuccessResponse, TransactionID: m.TransactionID}
	require.NoError(t, resp.AppendXORMappedAddress(
		netip.MustParseAddrPort("[2001:db8:1234:5678:11:2233:4455:6677]:32853")))
	value, _ = resp.Get(AttrXORMappedAddress)
	require.Equal(t, []byte{
		0x00, 0x02, 0xa1, 0x47,
		0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79,
		0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9,
	}, value)
}

// FuzzUnmarshal checks that no input panics, and that whatever parses also
// survives a marshal and parse round trip unchanged.
func FuzzUnmarshal(f *testing.F) {
	f.Add(rfc5769Request)
	f.Add(make([]byte, HeaderSize))
	plain := Message{Type: BindingSuccessResponse}
	plain.Add(AttrSoftware, []byte("abc"))
	seed, err := plain.MarshalBinary()
	require.NoError(f, err)
	f.Add(seed)

	f.Fuzz(func(t *testing.T, data []byte) {
		var m Message
		if m.UnmarshalBinary(data) != nil {
			return
		}

		again, err := m.MarshalBinary()
		require.NoError(t, err)

		var reparsed Message
		require.NoError(t, reparsed.UnmarshalBinary(again))
		require.Equal(t, m.Type, reparsed.Type)
		require.Equal(t, m.TransactionID, reparsed.TransactionID)
		require.Equal(t, m.Fingerprint, reparsed.Fingerprint)
		require.Equal(t, len(m.Attributes), len(reparsed.Attributes))
		for i, a := range m.Attributes {
			require.Equal(t, a.Type, reparsed.Attributes[i].Type)
			require.True(t, bytes.Equal(a.Value, reparsed.Attributes[i].Value))
		}
	})
}

func TestParseAttrType(t *testing.T) {
	for s, want := range map[string]AttrType{"0x8ad0": 0x8ad0, "35536": 0x8ad0, "0xffff": 0xffff, "0x0020": AttrXORMappedAddress} {
		got, err := ParseAttrType(s)
		require.NoError(t, err, s)
		require.Equal(t, want, got, s)
	}

	for _, s := range []string{"", "x", "0x10000", "-1"} {
		_, err := ParseAttrType(s)
		require.Error(t, err, s)
	}

	got, err := ParseAttrType(AttrFingerprint.String())
	require.NoError(t, err)
	require.Equal(t, AttrFingerprint, got)
}
