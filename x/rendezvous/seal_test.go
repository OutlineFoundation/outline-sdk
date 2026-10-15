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

package rendezvous

import (
	"bytes"
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestSealRoundTrip(t *testing.T) {
	s := newLoopSealer(t, testSecret)

	session, err := newSessionID()
	require.NoError(t, err)
	want := frame{kind: kindData, seq: 3, total: 7, session: session, payload: []byte("hello")}

	sealed, err := s.seal(want)
	require.NoError(t, err)

	got, err := s.open(sealed)
	require.NoError(t, err)
	require.Equal(t, want.kind, got.kind)
	require.Equal(t, want.seq, got.seq)
	require.Equal(t, want.total, got.total)
	require.Equal(t, want.session, got.session)
	require.Equal(t, want.payload, got.payload)
}

func TestSealHidesEverythingButTheNonce(t *testing.T) {
	s := newLoopSealer(t, testSecret)
	payload := []byte("a recognisable plaintext")
	sealed, err := s.seal(frame{kind: kindData, seq: 0, total: 1, payload: payload})
	require.NoError(t, err)
	require.False(t, bytes.Contains(sealed, payload), "payload must not appear in the clear")
}

func TestSealIsRandomised(t *testing.T) {
	s := newLoopSealer(t, testSecret)
	f := frame{kind: kindData, seq: 0, total: 1, payload: []byte("same payload")}

	first, err := s.seal(f)
	require.NoError(t, err)
	second, err := s.seal(f)
	require.NoError(t, err)
	require.NotEqual(t, first, second, "a fresh nonce must make identical frames differ on the wire")
}

func TestOpenWithWrongSecret(t *testing.T) {
	mine, err := newSealer(testSecret, roleClient)
	require.NoError(t, err)
	theirs, err := newSealer([]byte("some other secret"), roleServer)
	require.NoError(t, err)

	sealed, err := mine.seal(frame{kind: kindData, seq: 0, total: 1, payload: []byte("x")})
	require.NoError(t, err)

	_, err = theirs.open(sealed)
	require.ErrorIs(t, err, ErrNotSealed)
}

// TestOpenRejectsUnsealedBytes is the probe-resistance check: anything a peer
// without the key can put in the attribute must be rejected as not ours, so
// the server falls through to its ordinary response.
func TestOpenRejectsUnsealedBytes(t *testing.T) {
	s := newLoopSealer(t, testSecret)

	for _, size := range []int{0, 1, overheadSize - 1, overheadSize, 64, 512} {
		probe := make([]byte, size)
		_, err := rand.Read(probe)
		require.NoError(t, err)
		_, err = s.open(probe)
		require.ErrorIs(t, err, ErrNotSealed, "size %d", size)
	}
}

func TestOpenRejectsTamperedCiphertext(t *testing.T) {
	s := newLoopSealer(t, testSecret)
	sealed, err := s.seal(frame{kind: kindData, seq: 0, total: 1, payload: []byte("payload")})
	require.NoError(t, err)

	for i := range sealed {
		tampered := append([]byte(nil), sealed...)
		tampered[i] ^= 0x01
		_, err := s.open(tampered)
		require.ErrorIs(t, err, ErrNotSealed, "flipping byte %d must be detected", i)
	}
}

func TestSealRejectsOversizedChunk(t *testing.T) {
	s := newLoopSealer(t, testSecret)
	_, err := s.seal(frame{kind: kindData, seq: 0, total: 1, payload: make([]byte, MaxChunkPayload+1)})
	require.Error(t, err)
}

func TestSealedChunkFitsOneDatagram(t *testing.T) {
	s := newLoopSealer(t, testSecret)
	sealed, err := s.seal(frame{kind: kindData, seq: 0, total: 1, payload: make([]byte, MaxChunkPayload)})
	require.NoError(t, err)

	// STUN header, attribute header, and the sealed chunk must stay inside the
	// 1232 bytes that cross an IPv6 path without fragmenting.
	require.LessOrEqual(t, 20+4+len(sealed), 1232)
}

func TestNewSealerRejectsEmptySecret(t *testing.T) {
	_, err := newSealer(nil, roleClient)
	require.Error(t, err)
}

func TestSplit(t *testing.T) {
	t.Run("empty payload still sends one chunk", func(t *testing.T) {
		chunks, err := split(nil)
		require.NoError(t, err)
		require.Len(t, chunks, 1)
		require.Empty(t, chunks[0])
	})
	t.Run("exact multiple", func(t *testing.T) {
		chunks, err := split(make([]byte, 2*MaxChunkPayload))
		require.NoError(t, err)
		require.Len(t, chunks, 2)
	})
	t.Run("remainder", func(t *testing.T) {
		chunks, err := split(make([]byte, 2*MaxChunkPayload+1))
		require.NoError(t, err)
		require.Len(t, chunks, 3)
		require.Len(t, chunks[2], 1)
	})
	t.Run("too large", func(t *testing.T) {
		_, err := split(make([]byte, MaxPayload+1))
		require.ErrorIs(t, err, ErrPayloadTooLarge)
	})
}

func TestAssembler(t *testing.T) {
	t.Run("in order", func(t *testing.T) {
		a := newAssembler(3)
		for i, part := range []string{"abc", "def", "ghi"} {
			complete, err := a.add(uint16(i), []byte(part))
			require.NoError(t, err)
			require.Equal(t, i == 2, complete)
		}
		require.Equal(t, []byte("abcdefghi"), a.payload())
	})
	t.Run("out of order", func(t *testing.T) {
		a := newAssembler(3)
		for _, i := range []uint16{2, 0, 1} {
			_, err := a.add(i, []byte{byte('a' + i)})
			require.NoError(t, err)
		}
		require.Equal(t, []byte("abc"), a.payload())
	})
	t.Run("duplicates do not complete early", func(t *testing.T) {
		a := newAssembler(2)
		complete, err := a.add(0, []byte("x"))
		require.NoError(t, err)
		require.False(t, complete)
		complete, err = a.add(0, []byte("x"))
		require.NoError(t, err)
		require.False(t, complete, "a retransmitted chunk must not count twice")
		complete, err = a.add(1, []byte("y"))
		require.NoError(t, err)
		require.True(t, complete)
	})
	t.Run("out of range", func(t *testing.T) {
		a := newAssembler(1)
		_, err := a.add(1, nil)
		require.Error(t, err)
	})
}

func TestSplitAndReassemble(t *testing.T) {
	payload := make([]byte, 5*MaxChunkPayload+17)
	_, err := rand.Read(payload)
	require.NoError(t, err)

	chunks, err := split(payload)
	require.NoError(t, err)
	a := newAssembler(uint16(len(chunks)))
	for i, c := range chunks {
		_, err := a.add(uint16(i), c)
		require.NoError(t, err)
	}
	require.Equal(t, payload, a.payload())
}

// newLoopSealer seals as a client and opens as a server, so a test can round
// trip a frame through one value.
func newLoopSealer(t *testing.T, secret []byte) *sealer {
	t.Helper()
	client, err := newSealer(secret, roleClient)
	require.NoError(t, err)
	server, err := newSealer(secret, roleServer)
	require.NoError(t, err)

	return &sealer{sealAEAD: client.sealAEAD, openAEAD: server.openAEAD}
}

// TestSealedFrameDoesNotOpenForItsOwnSide is the reflection check: a frame
// handed back to the side that sealed it must not open, or a client could be
// given its own request as the server's response.
func TestSealedFrameDoesNotOpenForItsOwnSide(t *testing.T) {
	for _, r := range []role{roleClient, roleServer} {
		s, err := newSealer(testSecret, r)
		require.NoError(t, err)
		sealed, err := s.seal(frame{kind: kindData, seq: 0, total: 1, payload: []byte("x")})
		require.NoError(t, err)
		_, err = s.open(sealed)
		require.ErrorIs(t, err, ErrNotSealed)
	}
}

func TestSealCarriesTimeAndNonce(t *testing.T) {
	s := newLoopSealer(t, testSecret)

	sealed, err := s.seal(frame{kind: kindPoll, seq: 0, total: 1})
	require.NoError(t, err)
	got, err := s.open(sealed)
	require.NoError(t, err)
	require.WithinDuration(t, time.Now(), got.sealedAt, 2*time.Second)
	require.Equal(t, sealed[:nonceSize], got.nonce[:])

	at := time.Unix(1_700_000_000, 0)
	sealed, err = s.seal(frame{kind: kindPoll, seq: 0, total: 1, sealedAt: at})
	require.NoError(t, err)
	got, err = s.open(sealed)
	require.NoError(t, err)
	require.True(t, at.Equal(got.sealedAt))
}
