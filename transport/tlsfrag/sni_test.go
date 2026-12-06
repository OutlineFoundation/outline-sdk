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
	"testing"

	"github.com/google/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestSNIFragFuncSplitsInMiddleOfHostName(t *testing.T) {
	cases := []struct {
		msg  string
		exts [][]byte
		host string
	}{
		{
			msg:  "sni only",
			exts: [][]byte{sniExtension("example.com")},
			host: "example.com",
		},
		{
			msg: "sni after other extensions",
			exts: [][]byte{
				extension(43, []byte{0x02, 0x03, 0x04}),                         // supported_versions
				extension(51, []byte{0x00, 0x05, 0x00, 0x1d, 0x00, 0x01, 0xaa}), // key_share
				sniExtension("www.example.com"),
				extension(10, []byte{0x00, 0x02, 0x00, 0x1d}), // supported_groups
			},
			host: "www.example.com",
		},
		{
			msg: "host_name preceded by unknown name type",
			exts: [][]byte{extension(extensionTypeServerName, serverNameList(
				serverName(7, []byte("ignored")),
				serverName(sniNameTypeHostName, []byte("example.org")),
			))},
			host: "example.org",
		},
		{
			msg:  "single character host name",
			exts: [][]byte{sniExtension("a")},
			host: "a",
		},
	}

	for _, tc := range cases {
		t.Run(tc.msg, func(t *testing.T) {
			record := clientHello(tc.exts...)
			start, end, ok := findSNIHostName(record)
			require.True(t, ok)
			require.Equal(t, tc.host, string(record[start:end]))

			n := SNIFragFunc(record)
			require.Equal(t, start+len(tc.host)/2, n)
			require.Equal(t, tc.host[:len(tc.host)/2], string(record[start:n]))
			require.Equal(t, tc.host[len(tc.host)/2:], string(record[n:end]))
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
	require.Equal(t, "examp", string(frag1[len(frag1)-5:]))
	require.Contains(t, string(frag2), "le.com")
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
