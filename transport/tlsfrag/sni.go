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

	"golang.org/x/crypto/cryptobyte"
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
	s := cryptobyte.String(msg)

	// Handshake header: msg_type (1) + length (3). If the length runs past msg, the Client Hello continues in a
	// following record and the SNI may not be in this one.
	var msgType uint8
	var body cryptobyte.String
	if !s.ReadUint8(&msgType) || msgType != handshakeTypeClientHello || !s.ReadUint24LengthPrefixed(&body) {
		return 0, 0, false
	}

	// legacy_version + random + legacy_session_id + cipher_suites + legacy_compression_methods
	var sessionID, cipherSuites, compressionMethods, extensions cryptobyte.String
	if !body.Skip(clientHelloVersionLen+clientHelloRandomLen) ||
		!body.ReadUint8LengthPrefixed(&sessionID) ||
		!body.ReadUint16LengthPrefixed(&cipherSuites) ||
		!body.ReadUint8LengthPrefixed(&compressionMethods) ||
		!body.ReadUint16LengthPrefixed(&extensions) {
		return 0, 0, false
	}

	for !extensions.Empty() {
		var extType uint16
		var extData cryptobyte.String
		if !extensions.ReadUint16(&extType) || !extensions.ReadUint16LengthPrefixed(&extData) {
			return 0, 0, false
		}
		if extType != extensionTypeServerName {
			continue
		}

		var serverNames cryptobyte.String
		if !extData.ReadUint16LengthPrefixed(&serverNames) {
			return 0, 0, false
		}
		for !serverNames.Empty() {
			var nameType uint8
			var name cryptobyte.String
			if !serverNames.ReadUint8(&nameType) || !serverNames.ReadUint16LengthPrefixed(&name) {
				return 0, 0, false
			}
			if nameType != sniNameTypeHostName {
				continue
			}
			if name.Empty() {
				return 0, 0, false
			}
			// name is a sub-slice of msg, so both capacities extend to the same end of the underlying array and
			// their difference is the offset of name within msg.
			start = cap(msg) - cap(name)
			return start, start + len(name), true
		}
		// RFC 6066 forbids more than one server_name extension, so stop at the first one.
		return 0, 0, false
	}
	return 0, 0, false
}
