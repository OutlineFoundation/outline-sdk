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
	"crypto/tls"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestSNIFragFuncSplitsSecondLevelLabel(t *testing.T) {
	cases := []struct {
		msg          string
		exts         [][]byte
		host         string
		want1, want2 string // host name bytes expected in the first and second record
	}{
		{
			msg:   "sni only",
			exts:  [][]byte{sniExtension("example.com")},
			host:  "example.com",
			want1: "exa", want2: "mple.com",
		},
		{
			msg: "sni after other extensions",
			exts: [][]byte{
				extension(43, []byte{0x02, 0x03, 0x04}),                         // supported_versions
				extension(51, []byte{0x00, 0x05, 0x00, 0x1d, 0x00, 0x01, 0xaa}), // key_share
				sniExtension("www.example.com"),
				extension(10, []byte{0x00, 0x02, 0x00, 0x1d}), // supported_groups
			},
			host:  "www.example.com",
			want1: "www.exa", want2: "mple.com",
		},
		{
			msg: "host_name preceded by unknown name type",
			exts: [][]byte{extension(extensionTypeServerName, serverNameList(
				serverName(7, []byte("ignored")),
				serverName(sniNameTypeHostName, []byte("example.org")),
			))},
			host:  "example.org",
			want1: "exa", want2: "mple.org",
		},
		{
			msg:   "long subdomain prefix",
			exts:  [][]byte{sniExtension("accounts.google.com")},
			host:  "accounts.google.com",
			want1: "accounts.goo", want2: "gle.com",
		},
		{
			msg:   "two-level public suffix",
			exts:  [][]byte{sniExtension("www.bbc.co.uk")},
			host:  "www.bbc.co.uk",
			want1: "www.b", want2: "bc.co.uk",
		},
		{
			msg:   "single character label",
			exts:  [][]byte{sniExtension("x.com")},
			host:  "x.com",
			want1: "x", want2: ".com",
		},
		{
			msg:   "single label host",
			exts:  [][]byte{sniExtension("localhost")},
			host:  "localhost",
			want1: "loca", want2: "lhost",
		},
	}

	for _, tc := range cases {
		t.Run(tc.msg, func(t *testing.T) {
			record := clientHello(tc.exts...)
			start, end, ok := findSNIHostName(record)
			require.True(t, ok)
			require.Equal(t, tc.host, string(record[start:end]))

			n := SNIFragFunc(record)
			require.Equal(t, tc.want1, string(record[start:n]))
			require.Equal(t, tc.want2, string(record[n:end]))
		})
	}
}

func TestHostNameSplitPoint(t *testing.T) {
	cases := []struct {
		host         string
		want1, want2 string
	}{
		// Common shapes: the split lands in the middle of the registrable domain's first label.
		{"google.com", "goo", "gle.com"},
		{"example.com", "exa", "mple.com"},
		{"www.google.com", "www.goo", "gle.com"},
		{"accounts.google.com", "accounts.goo", "gle.com"},
		{"static.xx.fbcdn.net", "static.xx.fb", "cdn.net"},
		{"a.b.c.d.example.com", "a.b.c.d.exa", "mple.com"},
		{"cdn.example.com.cdn.cloudflare.net", "cdn.example.com.cdn.cloud", "flare.net"},

		// Label lengths: odd lengths round down, short labels keep at least one byte in the first fragment.
		{"youtube.com", "you", "tube.com"},
		{"github.com", "git", "hub.com"},
		{"www.bbc.com", "www.b", "bc.com"},
		{"vk.com", "v", "k.com"},
		{"x.com", "x", ".com"}, // one-letter label: cannot be split, but the TLD is separated from it
		{"a.co.uk", "a", ".co.uk"},
		{strings.Repeat("a", 63) + ".com", strings.Repeat("a", 31), strings.Repeat("a", 32) + ".com"},

		// Two-letter TLDs with a common second-level suffix: step over the suffix label.
		{"www.bbc.co.uk", "www.b", "bc.co.uk"},
		{"bbc.co.uk", "b", "bc.co.uk"},
		{"ab.co.uk", "a", "b.co.uk"},
		{"example.co.uk", "exa", "mple.co.uk"},
		{"www.google.com.hk", "www.goo", "gle.com.hk"},
		{"www.example.com.cn", "www.exa", "mple.com.cn"},
		{"example.com.br", "exa", "mple.com.br"},
		{"www.amazon.co.jp", "www.ama", "zon.co.jp"},
		{"example.ac.uk", "exa", "mple.ac.uk"},
		{"example.or.jp", "exa", "mple.or.jp"},
		{"example.ne.jp", "exa", "mple.ne.jp"},
		{"example.go.jp", "exa", "mple.go.jp"},
		{"example.gov.uk", "exa", "mple.gov.uk"},
		{"example.org.uk", "exa", "mple.org.uk"},
		{"example.edu.au", "exa", "mple.edu.au"},
		{"example.net.au", "exa", "mple.net.au"},
		{"www.example.gov.uk", "www.exa", "mple.gov.uk"},
		{"example.com.de", "exa", "mple.com.de"}, // private suffix, but the same rule applies
		{"co.uk", "c", "o.uk"},                   // nothing before the suffix: split the suffix label itself

		// Two-letter TLDs without a common second-level suffix: the label before the TLD is the one that matters.
		{"ab.cd", "a", "b.cd"},
		{"mail.ab.cd", "mail.a", "b.cd"},
		{"example.io", "exa", "mple.io"},
		{"sub.example.co", "sub.exa", "mple.co"}, // .co is Colombia's TLD, not a suffix label here
		{"example.de", "exa", "mple.de"},

		// A suffix-list label is only special directly under a two-letter TLD.
		{"www.co.com", "www.c", "o.com"},
		{"www.example.gov", "www.exa", "mple.gov"},
		{"co.example.com", "co.exa", "mple.com"},
		{"gov.example.com", "gov.exa", "mple.com"},
		{"example.museum", "exa", "mple.museum"},
		{"sub.example.dev", "sub.exa", "mple.dev"},

		// Characters: hyphens, digits, punycode and upper case are plain bytes.
		{"my-site.com", "my-", "site.com"},
		{"ab-cd.com", "ab", "-cd.com"},
		{"123.com", "1", "23.com"},
		{"xn--80ak6aa92e.com", "xn--80a", "k6aa92e.com"},
		{"xn--mnchen-3ya.de", "xn--mnc", "hen-3ya.de"},
		{"EXAMPLE.COM", "EXA", "MPLE.COM"},
		{"WWW.BBC.CO.UK", "WWW.B", "BC.CO.UK"}, // the suffix list is matched case-insensitively
		{"www.bbc.Co.uk", "www.b", "bc.Co.uk"},

		// Trailing dot is ignored.
		{"example.com.", "exa", "mple.com."},
		{"www.example.com.", "www.exa", "mple.com."},
		{"www.example.co.uk.", "www.exa", "mple.co.uk."},
		{"example.", "exa", "mple."},

		// Single label: split in half.
		{"localhost", "loca", "lhost"},
		{"a", "", "a"},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			n := hostNameSplitPoint([]byte(tc.host))
			require.Equal(t, tc.want1, tc.host[:n])
			require.Equal(t, tc.want2, tc.host[n:])
		})
	}
}

// TestHostNameSplitPointUnideal pins the behavior for host names where the split does not land inside the label a
// censor is most likely to match on. The rule is deliberately simple (a fixed list of second-level suffix labels
// instead of the public suffix list, no validation), so these inputs are handled consistently
// and without panicking, but not ideally. They document the trade-off, not a requirement: if the rule changes, update
// the expectations here.
func TestHostNameSplitPointUnideal(t *testing.T) {
	cases := []struct {
		host         string
		want1, want2 string
	}{
		// Public suffixes under a generic TLD are not recognized, so the customer's label survives intact.
		{"example.co.com", "example.c", "o.com"},
		{"example.us.com", "example.u", "s.com"},
		{"example.github.io", "example.git", "hub.io"},
		{"myapp.herokuapp.com", "myapp.hero", "kuapp.com"},
		{"example.blogspot.com", "example.blog", "spot.com"},
		{"s3.amazonaws.com", "s3.amaz", "onaws.com"},
		{"raw.githubusercontent.com", "raw.githubus", "ercontent.com"},

		// Country-code second-level suffixes outside the small list: the suffix label gets split instead.
		{"www.example.gob.mx", "www.example.g", "ob.mx"},
		{"example.gouv.fr", "example.go", "uv.fr"},
		{"example.ltd.uk", "example.l", "td.uk"},
		{"example.in.ua", "example.i", "n.ua"},
		{"www.example.pvt.k12.ma.us", "www.example.pvt.k12.m", "a.us"},

		// Nothing but a suffix: there is no better label to pick, so an arbitrary one is split.
		{"www.co.uk", "w", "ww.co.uk"},

		// Malformed or non-DNS names are not validated; they split somewhere and never panic.
		{"192.168.0.1", "192.168.0", ".1"},
		{"::1", ":", ":1"},
		{"example..com", "example..", "com"},
		{".com", ".", "com"},
		{".", "", "."},
		{"", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.host, func(t *testing.T) {
			n := hostNameSplitPoint([]byte(tc.host))
			require.Equal(t, tc.want1, tc.host[:n])
			require.Equal(t, tc.want2, tc.host[n:])
		})
	}
}

func TestSNIFragFuncDoesNotSplitWithoutHostName(t *testing.T) {
	validHello := clientHello(sniExtension("example.com"))
	cases := []struct {
		msg    string
		record []byte
	}{
		{"empty", nil},
		{"not a client hello", append([]byte{0x02}, validHello[1:]...)}, // ServerHello
		{"no extensions", clientHello()},
		{"no sni extension", clientHello(extension(43, []byte{0x02, 0x03, 0x04}))},
		{"empty host name", clientHello(sniExtension(""))},
		{"sni without host_name entry", clientHello(extension(extensionTypeServerName, serverNameList(serverName(7, []byte("x")))))},
		{"truncated inside extensions", validHello[:len(validHello)-4]},
		{"truncated inside header", validHello[:3]},
		{"client hello spans multiple records", func() []byte {
			r := append([]byte{}, validHello...)
			// Claim the handshake message is one byte longer than the record.
			bodyLen := int(r[1])<<16 | int(r[2])<<8 | int(r[3]) + 1
			r[1], r[2], r[3] = byte(bodyLen>>16), byte(bodyLen>>8), byte(bodyLen)
			return r
		}()},
		{"extensions length exceeds body", func() []byte {
			r := append([]byte{}, validHello...)
			// extensions length lives right after compression methods; locate it by walking the fixed layout.
			p := 4 + 2 + 32
			p += 1 + int(r[p])                           // session id
			p += 2 + int(binary.BigEndian.Uint16(r[p:])) // cipher suites
			p += 1 + int(r[p])                           // compression methods
			binary.BigEndian.PutUint16(r[p:], 0xffff)
			return r
		}()},
	}

	for _, tc := range cases {
		t.Run(tc.msg, func(t *testing.T) {
			_, _, ok := findSNIHostName(tc.record)
			require.False(t, ok)
			require.Equal(t, 0, SNIFragFunc(tc.record))
		})
	}
}

// Make sure SNIFragFunc understands the Client Hello produced by Go's crypto/tls.
func TestSNIFragFuncOnCryptoTLSClientHello(t *testing.T) {
	const host = "www.example.com"
	record := captureClientHello(t, host)

	start, end, ok := findSNIHostName(record)
	require.True(t, ok)
	require.Equal(t, host, string(record[start:end]))

	n := SNIFragFunc(record)
	require.Equal(t, "www.exa", string(record[start:n]))
	require.Equal(t, "mple.com", string(record[n:end]))
}

// Make sure the dialer actually emits two records with the host name straddling the boundary.
func TestStreamDialerFuncWithSNIFragFunc(t *testing.T) {
	const host = "example.com"
	payload := clientHello(sniExtension(host))
	hello := constructTLSRecord(t, layers.TLSHandshake, 0x0301, payload)
	req := constructTLSRecord(t, layers.TLSApplicationData, 0x0303, []byte{0xff, 0xee, 0xdd})

	inner := &collectStreamDialer{}
	conn := assertCanDialFragFunc(t, inner, "example.com:443", SNIFragFunc)
	defer conn.Close()
	assertCanWriteAll(t, conn, net.Buffers{hello, req})

	n := SNIFragFunc(payload)
	frag1 := constructTLSRecord(t, layers.TLSHandshake, 0x0301, payload[:n])
	frag2 := constructTLSRecord(t, layers.TLSHandshake, 0x0301, payload[n:])
	require.Equal(t, net.Buffers{append(frag1, frag2...), req}, inner.bufs)
	require.True(t, len(frag1) > 0 && len(frag2) > 0)
	require.Equal(t, "exa", string(frag1[len(frag1)-3:]))
	require.Contains(t, string(frag2), "mple.com")
	require.NotContains(t, string(frag1), host)
	require.NotContains(t, string(frag2), host)
}

// Private test helpers

// clientHello builds a minimal Client Hello handshake message (without the 5-byte record header) carrying exts.
func clientHello(exts ...[]byte) []byte {
	body := []byte{0x03, 0x03}                  // legacy_version
	body = append(body, make([]byte, 32)...)    // random
	body = append(body, 0x00)                   // legacy_session_id (empty)
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher_suites: TLS_AES_128_GCM_SHA256
	body = append(body, 0x01, 0x00)             // legacy_compression_methods: null
	var extData []byte
	for _, e := range exts {
		extData = append(extData, e...)
	}
	body = append(body, uint16Prefixed(extData)...)

	msg := []byte{handshakeTypeClientHello, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(msg, body...)
}

func extension(typ int, data []byte) []byte {
	ext := []byte{byte(typ >> 8), byte(typ)}
	return append(ext, uint16Prefixed(data)...)
}

func sniExtension(host string) []byte {
	return extension(extensionTypeServerName, serverNameList(serverName(sniNameTypeHostName, []byte(host))))
}

func serverNameList(names ...[]byte) []byte {
	var list []byte
	for _, n := range names {
		list = append(list, n...)
	}
	return uint16Prefixed(list)
}

func serverName(nameType byte, name []byte) []byte {
	return append([]byte{nameType}, uint16Prefixed(name)...)
}

func uint16Prefixed(data []byte) []byte {
	return append([]byte{byte(len(data) >> 8), byte(len(data))}, data...)
}

// captureClientHello runs a crypto/tls client handshake against a pipe and returns the payload of the first record
// it writes, which is the Client Hello.
func captureClientHello(t *testing.T, serverName string) []byte {
	clientSide, serverSide := net.Pipe()
	defer serverSide.Close()

	go func() {
		defer clientSide.Close()
		tlsConn := tls.Client(clientSide, &tls.Config{ServerName: serverName})
		tlsConn.Handshake() // fails once serverSide is closed; we only need the Client Hello
	}()

	hdr := make([]byte, recordHeaderLen)
	_, err := io.ReadFull(serverSide, hdr)
	require.NoError(t, err)
	require.Equal(t, recordTypeHandshake, hdr[0])
	payload := make([]byte, binary.BigEndian.Uint16(hdr[3:5]))
	_, err = io.ReadFull(serverSide, payload)
	require.NoError(t, err)
	return payload
}
