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

/*
Package stun implements the subset of STUN ([RFC 8489]) needed to carry extra
data inside an otherwise ordinary Binding transaction.

The package is deliberately small: it encodes and decodes messages and
attributes, and it knows about XOR-MAPPED-ADDRESS and FINGERPRINT. It holds no
policy. Callers decide which attributes to send and what they mean.

# Comprehension-optional attributes

RFC 8489 splits the attribute space in two at 0x8000. An attribute type below
0x8000 is comprehension-required: a receiver that does not understand it must
reject the message. An attribute type at or above 0x8000 is
comprehension-optional, and a receiver that does not understand it must ignore
it and process the rest of the message normally.

That asymmetry is what makes a comprehension-optional attribute usable as a
carrier. A Binding Request carrying one still gets a well-formed Binding
Success Response from any compliant STUN server, whether or not the server
knows what the attribute means. See [AttrType.ComprehensionOptional].

Choosing a type in the unassigned part of the comprehension-optional range
keeps the attribute from colliding with a real one. The IANA registry is the
authority on what is assigned.

[RFC 8489]: https://www.rfc-editor.org/rfc/rfc8489
*/
package stun

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"net/netip"
	"strconv"
)

const (
	// MagicCookie is the fixed value in every STUN message header, used to
	// tell STUN apart from other protocols on the same port.
	MagicCookie uint32 = 0x2112A442

	// HeaderSize is the size in bytes of the STUN message header.
	HeaderSize = 20

	// TransactionIDSize is the size in bytes of the STUN transaction ID.
	TransactionIDSize = 12

	// fingerprintXOR is XORed into the CRC-32 carried in FINGERPRINT, so the
	// value cannot be mistaken for a plain checksum of the message.
	fingerprintXOR uint32 = 0x5354554e
)

// MessageType is a STUN message type, combining a method and a class.
type MessageType uint16

// The message types used by a Binding transaction.
const (
	BindingRequest         MessageType = 0x0001
	BindingIndication      MessageType = 0x0011
	BindingSuccessResponse MessageType = 0x0101
	BindingErrorResponse   MessageType = 0x0111
)

// AttrType is a STUN attribute type.
type AttrType uint16

// The attribute types this package knows by name. Others pass through as raw
// values.
const (
	AttrMappedAddress     AttrType = 0x0001
	AttrUsername          AttrType = 0x0006
	AttrMessageIntegrity  AttrType = 0x0008
	AttrErrorCode         AttrType = 0x0009
	AttrUnknownAttributes AttrType = 0x000a
	AttrRealm             AttrType = 0x0014
	AttrNonce             AttrType = 0x0015
	AttrXORMappedAddress  AttrType = 0x0020
	AttrSoftware          AttrType = 0x8022
	AttrAlternateServer   AttrType = 0x8023
	AttrFingerprint       AttrType = 0x8028
)

// ComprehensionOptional reports whether a receiver that does not understand
// this attribute type must ignore it rather than reject the message. It is
// true for types at or above 0x8000.
func (t AttrType) ComprehensionOptional() bool {
	return t >= 0x8000
}

func (t AttrType) String() string {
	return fmt.Sprintf("0x%04x", uint16(t))
}

// ParseAttrType parses an attribute type written as [AttrType.String] prints
// it, such as "0x8ad0", or in decimal.
func ParseAttrType(s string) (AttrType, error) {
	v, err := strconv.ParseUint(s, 0, 16)
	if err != nil {
		return 0, fmt.Errorf("stun: invalid attribute type %q: %w", s, err)
	}

	return AttrType(v), nil
}

// Attribute is one type-length-value attribute of a [Message]. Value holds the
// unpadded bytes; the padding needed to reach a four-byte boundary on the wire
// is added when marshaling and dropped when unmarshaling.
type Attribute struct {
	Type  AttrType
	Value []byte
}

// Message is a STUN message.
type Message struct {
	Type          MessageType
	TransactionID [TransactionIDSize]byte

	// Attributes are marshaled in order. Order is visible on the wire, so a
	// caller that wants to resemble a particular client controls it here.
	Attributes []Attribute

	// Fingerprint adds a FINGERPRINT attribute as the last attribute when
	// marshaling. Many WebRTC clients set it on every message they send.
	Fingerprint bool
}

// Errors returned when parsing a message.
var (
	ErrShortMessage  = errors.New("stun: message shorter than header")
	ErrMessageType   = errors.New("stun: first two bits of message are not zero")
	ErrMagicCookie   = errors.New("stun: wrong magic cookie")
	ErrMessageLength = errors.New("stun: message length does not match body")
	ErrAttrLength    = errors.New("stun: attribute extends past end of message")
	ErrFingerprint   = errors.New("stun: fingerprint mismatch or not the last attribute")
)

// ErrMessageTooLong is returned when marshaling a message whose attributes do
// not fit the 16-bit length field.
var ErrMessageTooLong = errors.New("stun: attributes exceed maximum message length")

// maxBodyLength is the largest attribute section the length field can state,
// given that it must be a multiple of four.
const maxBodyLength = 0xfffc

// NewTransactionID returns a random 96-bit transaction ID.
func NewTransactionID() ([TransactionIDSize]byte, error) {
	var id [TransactionIDSize]byte
	if _, err := rand.Read(id[:]); err != nil {
		return id, fmt.Errorf("stun: read random transaction ID: %w", err)
	}

	return id, nil
}

// Add appends an attribute. It does not check for duplicates.
func (m *Message) Add(t AttrType, value []byte) {
	m.Attributes = append(m.Attributes, Attribute{Type: t, Value: value})
}

// Get returns the value of the first attribute of the given type, and whether
// one was present.
func (m *Message) Get(t AttrType) ([]byte, bool) {
	for _, a := range m.Attributes {
		if a.Type == t {
			return a.Value, true
		}
	}

	return nil, false
}

// MarshalBinary encodes the message, including a FINGERPRINT attribute if
// [Message.Fingerprint] is set.
func (m *Message) MarshalBinary() ([]byte, error) {
	if m.Type&0xc000 != 0 {
		return nil, ErrMessageType
	}

	buf := make([]byte, HeaderSize, HeaderSize+128)
	binary.BigEndian.PutUint16(buf[0:2], uint16(m.Type))
	binary.BigEndian.PutUint32(buf[4:8], MagicCookie)
	copy(buf[8:HeaderSize], m.TransactionID[:])

	for _, a := range m.Attributes {
		if a.Type == AttrFingerprint {
			// The fingerprint covers the whole message, so it can only be
			// produced during marshaling.
			return nil, errors.New("stun: set Message.Fingerprint instead of adding the attribute")
		}
		var err error
		buf, err = appendAttribute(buf, a)
		if err != nil {
			return nil, err
		}

		if len(buf)-HeaderSize > maxBodyLength {
			return nil, ErrMessageTooLong
		}
	}

	if m.Fingerprint {
		if len(buf)-HeaderSize+8 > maxBodyLength {
			return nil, ErrMessageTooLong
		}

		// The length field must already count the FINGERPRINT attribute when
		// the CRC is computed over the message.
		setBodyLength(buf, len(buf)-HeaderSize+8)
		crc := crc32.ChecksumIEEE(buf) ^ fingerprintXOR
		var value [4]byte
		binary.BigEndian.PutUint32(value[:], crc)
		var err error
		buf, err = appendAttribute(buf, Attribute{Type: AttrFingerprint, Value: value[:]})
		if err != nil {
			return nil, err
		}
	}

	setBodyLength(buf, len(buf)-HeaderSize)

	return buf, nil
}

func setBodyLength(buf []byte, n int) {
	binary.BigEndian.PutUint16(buf[2:4], uint16(n))
}

func appendAttribute(buf []byte, a Attribute) ([]byte, error) {
	if len(a.Value) > 0xffff {
		return nil, fmt.Errorf("stun: attribute %v value too long: %d bytes", a.Type, len(a.Value))
	}

	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], uint16(a.Type))
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(a.Value)))

	buf = append(buf, hdr[:]...)
	buf = append(buf, a.Value...)

	if pad := -len(a.Value) & 3; pad != 0 {
		buf = append(buf, make([]byte, pad)...)
	}

	return buf, nil
}

// UnmarshalBinary decodes a message. It verifies the leading zero bits, the
// magic cookie and the length field. A FINGERPRINT attribute, if present, must
// be the last attribute; it is verified and reported through
// [Message.Fingerprint] rather than kept in Attributes.
//
// Attribute values alias the input slice.
func (m *Message) UnmarshalBinary(data []byte) error {
	if len(data) < HeaderSize {
		return ErrShortMessage
	}

	if data[0]&0xc0 != 0 {
		return ErrMessageType
	}

	if binary.BigEndian.Uint32(data[4:8]) != MagicCookie {
		return ErrMagicCookie
	}

	bodyLen := int(binary.BigEndian.Uint16(data[2:4]))
	if bodyLen%4 != 0 || HeaderSize+bodyLen > len(data) {
		return ErrMessageLength
	}

	*m = Message{Type: MessageType(binary.BigEndian.Uint16(data[0:2]))}
	copy(m.TransactionID[:], data[8:HeaderSize])

	body := data[HeaderSize : HeaderSize+bodyLen]
	for len(body) > 0 {
		if len(body) < 4 {
			return ErrAttrLength
		}

		attrType := AttrType(binary.BigEndian.Uint16(body[0:2]))
		valueLen := int(binary.BigEndian.Uint16(body[2:4]))
		padded := valueLen + (-valueLen & 3)

		if 4+padded > len(body) {
			return ErrAttrLength
		}

		value := body[4 : 4+valueLen]

		if attrType == AttrFingerprint {
			// RFC 8489 requires FINGERPRINT to be the last attribute.
			if valueLen != 4 || len(body) != 8 {
				return ErrFingerprint
			}
			// The CRC covers the message up to the start of this attribute,
			// with the length field counting it, which it already does here.
			covered := data[:HeaderSize+bodyLen-8]
			if crc32.ChecksumIEEE(covered)^fingerprintXOR != binary.BigEndian.Uint32(value) {
				return ErrFingerprint
			}
			m.Fingerprint = true
		} else {
			m.Add(attrType, value)
		}

		body = body[4+padded:]
	}

	return nil
}

// AppendXORMappedAddress adds an XOR-MAPPED-ADDRESS attribute holding addr,
// obfuscated with the magic cookie and transaction ID as RFC 8489 requires.
func (m *Message) AppendXORMappedAddress(addr netip.AddrPort) error {
	value, err := encodeXORAddress(addr, m.TransactionID)
	if err != nil {
		return err
	}

	m.Add(AttrXORMappedAddress, value)

	return nil
}

// XORMappedAddress returns the address in the XOR-MAPPED-ADDRESS attribute.
func (m *Message) XORMappedAddress() (netip.AddrPort, error) {
	value, ok := m.Get(AttrXORMappedAddress)
	if !ok {
		return netip.AddrPort{}, errors.New("stun: no XOR-MAPPED-ADDRESS attribute")
	}

	return decodeXORAddress(value, m.TransactionID)
}

// Address families, as carried in a STUN address attribute.
const (
	familyIPv4 = 0x01
	familyIPv6 = 0x02
)

func encodeXORAddress(addr netip.AddrPort, txID [TransactionIDSize]byte) ([]byte, error) {
	ip := addr.Addr().Unmap()
	if !ip.IsValid() {
		return nil, errors.New("stun: invalid address")
	}

	var family byte
	switch {
	case ip.Is4():
		family = familyIPv4
	case ip.Is6():
		family = familyIPv6
	default:
		return nil, errors.New("stun: unknown address family")
	}

	ipBytes := ip.AsSlice()
	value := make([]byte, 4+len(ipBytes))
	value[1] = family
	binary.BigEndian.PutUint16(value[2:4], addr.Port()^uint16(MagicCookie>>16))

	for i, b := range ipBytes {
		value[4+i] = b ^ xorByte(i, txID)
	}

	return value, nil
}

func decodeXORAddress(value []byte, txID [TransactionIDSize]byte) (netip.AddrPort, error) {
	if len(value) < 4 {
		return netip.AddrPort{}, errors.New("stun: address attribute too short")
	}

	var size int
	switch value[1] {
	case familyIPv4:
		size = 4
	case familyIPv6:
		size = 16
	default:
		return netip.AddrPort{}, fmt.Errorf("stun: unknown address family 0x%02x", value[1])
	}

	if len(value) < 4+size {
		return netip.AddrPort{}, errors.New("stun: address attribute too short for family")
	}

	port := binary.BigEndian.Uint16(value[2:4]) ^ uint16(MagicCookie>>16)
	ipBytes := make([]byte, size)
	for i := range ipBytes {
		ipBytes[i] = value[4+i] ^ xorByte(i, txID)
	}

	ip, ok := netip.AddrFromSlice(ipBytes)
	if !ok {
		return netip.AddrPort{}, errors.New("stun: invalid address bytes")
	}

	return netip.AddrPortFrom(ip, port), nil
}

// xorByte returns the byte that position i of an address is XORed with: the
// magic cookie for the first four bytes, then the transaction ID.
func xorByte(i int, txID [TransactionIDSize]byte) byte {
	if i < 4 {
		return byte(MagicCookie >> (24 - 8*i))
	}

	return txID[i-4]
}
