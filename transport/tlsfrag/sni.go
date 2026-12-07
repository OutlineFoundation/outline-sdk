// Copyright 2025 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package tlsfrag

import (
	"bytes"
	"encoding/binary"
)

// Client Hello handshake message layout from [RFC 8446]:
//
//	struct {
//	    HandshakeType msg_type = client_hello(1);        // 1 byte
//	    uint24 length;                                   // 3 bytes
//	    ProtocolVersion legacy_version;                  // 2 bytes
//	    Random random;                                   // 32 bytes
//	    opaque legacy_session_id<0..32>;                 // 1-byte length prefix
//	    CipherSuite cipher_suites<2..2^16-2>;            // 2-byte length prefix
//	    opaque legacy_compression_methods<1..2^8-1>;     // 1-byte length prefix
//	    Extension extensions<8..2^16-1>;                 // 2-byte length prefix
//	} ClientHello;
//
//	struct {
//	    ExtensionType extension_type;                    // 2 bytes
//	    opaque extension_data<0..2^16-1>;                // 2-byte length prefix
//	} Extension;
//
// And the server_name extension from [RFC 6066]:
//
//	struct {
//	    ServerName server_name_list<1..2^16-1>;          // 2-byte length prefix
//	} ServerNameList;
//
//	struct {
//	    NameType name_type;                              // 1 byte, host_name(0)
//	    opaque HostName<1..2^16-1>;                      // 2-byte length prefix
//	} ServerName;
//
// [RFC 8446]: https://datatracker.ietf.org/doc/html/rfc8446#section-4.1.2
// [RFC 6066]: https://datatracker.ietf.org/doc/html/rfc6066#section-3
const (
	handshakeTypeClientHello byte = 1

	clientHelloVersionLen = 2
	clientHelloRandomLen  = 32

	extensionTypeServerName      = 0
	sniNameTypeHostName     byte = 0
)

// SNIFragFunc is a [FragFunc] that splits the TLS Client Hello record inside the host name carried in the
// [Server Name Indication] (SNI) extension, so that neither of the two resulting records contains the complete server
// name. Use it with [NewStreamDialerFunc] or [WrapConnFragFunc] to fragment at the SNI without computing the split
// position by hand, which otherwise depends on the exact Client Hello layout produced by the TLS client in use:
//
//	dialer, err := tlsfrag.NewStreamDialerFunc(base, tlsfrag.SNIFragFunc)
//
// The split falls in the middle of the host name's second-level domain label, the part censors most often match on.
// For example, "accounts.google.com" is split into "accounts.goo" and "gle.com", so neither record carries "google"
// or "google.com". Common two-level public suffixes such as "co.uk" or "com.au" are recognized, so "www.bbc.co.uk"
// is split inside "bbc". A host name with a single label is split in half.
//
// If record is not a Client Hello message, the Client Hello spans more than one record, or it carries no host name in
// the SNI extension, SNIFragFunc returns 0 and the record is sent unfragmented.
//
// [Server Name Indication]: https://datatracker.ietf.org/doc/html/rfc6066#section-3
func SNIFragFunc(record []byte) int {
	start, end, ok := findSNIHostName(record)
	if !ok {
		return 0
	}
	return start + hostNameSplitPoint(record[start:end])
}

// hostNameSplitPoint returns how many leading bytes of host belong in the first fragment so that the split falls in
// the middle of the second-level domain label. The second-level label is the one before the top-level domain, unless
// the top-level domain is a two-letter country code and that label is a common second-level suffix (as in "co.uk"),
// in which case the label before it is used. A single-label host is split in half.
func hostNameSplitPoint(host []byte) int {
	host = bytes.TrimSuffix(host, []byte("."))
	labels := bytes.Split(host, []byte("."))
	if len(labels) < 2 {
		return len(host) / 2
	}
	k := len(labels) - 2
	if len(labels) >= 3 && len(labels[len(labels)-1]) == 2 && isCommonSecondLevelSuffix(labels[k]) {
		k--
	}
	labelStart := 0
	for _, l := range labels[:k] {
		labelStart += len(l) + 1
	}
	return labelStart + max(1, len(labels[k])/2)
}

// isCommonSecondLevelSuffix reports whether label is one of the generic second-level labels that country-code TLDs
// commonly use for registrations (e.g. "co" in "co.uk", "com" in "com.au", "ne" in "ne.jp"). This is a deliberately
// small list rather than the full public suffix list, which would add megabytes to a binary. Host names are
// case-insensitive, so the comparison is too.
func isCommonSecondLevelSuffix(label []byte) bool {
	for _, suffix := range commonSecondLevelSuffixes {
		if bytes.EqualFold(label, suffix) {
			return true
		}
	}
	return false
}

var commonSecondLevelSuffixes = [][]byte{
	[]byte("co"), []byte("com"), []byte("net"), []byte("org"), []byte("edu"),
	[]byte("gov"), []byte("ac"), []byte("or"), []byte("ne"), []byte("go"),
}

// findSNIHostName parses the Client Hello handshake message msg and locates the first host_name entry of the SNI
// extension. It returns the start (inclusive) and end (exclusive) offsets of the host name within msg. It returns
// ok == false if msg is not a complete Client Hello message or it contains no non-empty host name.
func findSNIHostName(msg []byte) (start, end int, ok bool) {
	p := byteCursor{buf: msg}

	// Handshake header: msg_type (1) + length (3)
	msgType, ok := p.readUint8()
	if !ok || msgType != handshakeTypeClientHello {
		return 0, 0, false
	}
	bodyLen, ok := p.readUint24()
	if !ok {
		return 0, 0, false
	}
	bodyEnd := p.pos + bodyLen
	if bodyEnd > len(msg) {
		// The Client Hello continues in a following record; the SNI may not be in this one.
		return 0, 0, false
	}

	// legacy_version + random + legacy_session_id + cipher_suites + legacy_compression_methods
	if !p.skip(clientHelloVersionLen+clientHelloRandomLen) ||
		!p.skipUint8Vector() || !p.skipUint16Vector() || !p.skipUint8Vector() {
		return 0, 0, false
	}

	// extensions
	extLen, ok := p.readUint16()
	if !ok {
		return 0, 0, false
	}
	extEnd := p.pos + extLen
	if extEnd > bodyEnd {
		return 0, 0, false
	}
	for p.pos < extEnd {
		extType, ok := p.readUint16()
		if !ok {
			return 0, 0, false
		}
		dataLen, ok := p.readUint16()
		if !ok {
			return 0, 0, false
		}
		dataEnd := p.pos + dataLen
		if dataEnd > extEnd {
			return 0, 0, false
		}
		if extType != extensionTypeServerName {
			p.pos = dataEnd
			continue
		}

		// server_name_list
		listLen, ok := p.readUint16()
		if !ok {
			return 0, 0, false
		}
		listEnd := p.pos + listLen
		if listEnd > dataEnd {
			return 0, 0, false
		}
		for p.pos < listEnd {
			nameType, ok := p.readUint8()
			if !ok {
				return 0, 0, false
			}
			nameLen, ok := p.readUint16()
			if !ok {
				return 0, 0, false
			}
			nameEnd := p.pos + nameLen
			if nameEnd > listEnd {
				return 0, 0, false
			}
			if nameType == sniNameTypeHostName {
				if nameLen == 0 {
					return 0, 0, false
				}
				return p.pos, nameEnd, true
			}
			p.pos = nameEnd
		}
		// RFC 6066 forbids more than one server_name extension, so stop at the first one.
		return 0, 0, false
	}
	return 0, 0, false
}

// byteCursor is a bounds-checked reader over a byte slice. Every read method returns false (and leaves the cursor
// unchanged) when fewer bytes than requested remain.
type byteCursor struct {
	buf []byte
	pos int
}

func (c *byteCursor) skip(n int) bool {
	if n < 0 || c.pos+n > len(c.buf) {
		return false
	}
	c.pos += n
	return true
}

func (c *byteCursor) readUint8() (uint8, bool) {
	if c.pos+1 > len(c.buf) {
		return 0, false
	}
	v := c.buf[c.pos]
	c.pos++
	return v, true
}

func (c *byteCursor) readUint16() (int, bool) {
	if c.pos+2 > len(c.buf) {
		return 0, false
	}
	v := binary.BigEndian.Uint16(c.buf[c.pos:])
	c.pos += 2
	return int(v), true
}

func (c *byteCursor) readUint24() (int, bool) {
	if c.pos+3 > len(c.buf) {
		return 0, false
	}
	b := c.buf[c.pos:]
	c.pos += 3
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2]), true
}

// skipUint8Vector skips a vector with a 1-byte length prefix.
func (c *byteCursor) skipUint8Vector() bool {
	n, ok := c.readUint8()
	return ok && c.skip(int(n))
}

// skipUint16Vector skips a vector with a 2-byte length prefix.
func (c *byteCursor) skipUint16Vector() bool {
	n, ok := c.readUint16()
	return ok && c.skip(n)
}
