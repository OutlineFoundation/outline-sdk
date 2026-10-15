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
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// The framing that rides inside a carrier attribute. Everything but the nonce
// is encrypted, so a censor sees a nonce followed by bytes indistinguishable
// from random, and learns neither the chunk count nor which session a message
// belongs to.
//
//	sealed := nonce[12] || AES-256-GCM(key, nonce, plaintext)
//
//	plaintext:
//	  [0]      version
//	  [1]      kind
//	  [2:4]    seq, big endian
//	  [4:6]    total, big endian
//	  [6:14]   time sealed, Unix seconds, big endian
//	  [14:26]  session
//	  [26:]    payload
//
// Each direction has its own key, so a frame one side sealed never opens as a
// frame from the other: a client cannot be handed its own request back as the
// response. The time lets a server refuse a frame recorded and sent again
// later; see the replay cache in stunserver.go.
const (
	frameVersion  = 1
	sessionIDSize = 12
	timeSize      = 8
	headerSize    = 6 + timeSize + sessionIDSize
	nonceSize     = 12
	overheadSize  = nonceSize + headerSize + 16 // 16 is the GCM tag.

	// MaxChunkPayload is the most payload one carrier message holds. It keeps
	// a sealed chunk, its attribute header, and the STUN header inside the
	// 1232 bytes that fit an IPv6 datagram without fragmenting.
	MaxChunkPayload = 1024

	// MaxChunks bounds how much a peer can make the other side buffer.
	MaxChunks = 64
)

// kind distinguishes the two things a client sends.
type kind uint8

const (
	// kindData carries one chunk of the request.
	kindData kind = 1
	// kindPoll asks for one chunk of the response. Polling, rather than
	// answering the last request chunk directly, keeps the server's response
	// timing independent of how long its handler runs.
	kindPoll kind = 2
)

// MaxPayload is the largest request or response this framing can carry.
const MaxPayload = MaxChunkPayload * MaxChunks

var (
	// ErrNotSealed means the bytes were not produced by a holder of the key.
	// A server treats this as "not one of ours" and serves its ordinary
	// response, which is what makes probing uninformative.
	ErrNotSealed = errors.New("rendezvous: payload does not open with this key")

	// ErrNoResponse means the server answered, but never with a response to
	// the exchange. That is all a client sees when the server does not hold
	// the secret, when its handler failed, or when the two clocks disagree by
	// more than the server allows.
	ErrNoResponse = errors.New("rendezvous: server produced no response")

	// ErrPayloadTooLarge means a payload exceeds [MaxPayload].
	ErrPayloadTooLarge = errors.New("rendezvous: payload too large")
)

type frame struct {
	kind    kind
	seq     uint16
	total   uint16
	session [sessionIDSize]byte
	payload []byte

	// sealedAt is stamped by seal (now, if left zero) and reported by open,
	// to the second.
	sealedAt time.Time
	// nonce is reported by open. It identifies one sealed frame, which is what
	// a replay cache needs.
	nonce [nonceSize]byte
}

// role is the side of the exchange a sealer acts for.
type role uint8

const (
	roleClient role = iota
	roleServer
)

// sealer seals frames under its own side's key and opens frames sealed under
// the other side's, both derived from the shared secret.
type sealer struct {
	sealAEAD cipher.AEAD
	openAEAD cipher.AEAD
}

// The key infos separate the two directions from each other and from any other
// use of the same secret, such as the address derivation in rotate.go.
const (
	clientKeyInfo = "outline-rendezvous/v1 client frame key"
	serverKeyInfo = "outline-rendezvous/v1 server frame key"
)

func newSealer(secret []byte, r role) (*sealer, error) {
	if len(secret) == 0 {
		return nil, errors.New("rendezvous: empty secret")
	}

	sealInfo, openInfo := clientKeyInfo, serverKeyInfo
	if r == roleServer {
		sealInfo, openInfo = serverKeyInfo, clientKeyInfo
	}

	sealAEAD, err := newAEAD(secret, sealInfo)
	if err != nil {
		return nil, err
	}

	openAEAD, err := newAEAD(secret, openInfo)
	if err != nil {
		return nil, err
	}

	return &sealer{sealAEAD: sealAEAD, openAEAD: openAEAD}, nil
}

func newAEAD(secret []byte, info string) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, secret, nil, info, 32)
	if err != nil {
		return nil, fmt.Errorf("rendezvous: derive key: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("rendezvous: new cipher: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("rendezvous: new GCM: %w", err)
	}

	return aead, nil
}

func (s *sealer) seal(f frame) ([]byte, error) {
	if len(f.payload) > MaxChunkPayload {
		return nil, fmt.Errorf("rendezvous: chunk of %d bytes exceeds %d", len(f.payload), MaxChunkPayload)
	}

	plaintext := make([]byte, headerSize+len(f.payload))
	plaintext[0] = frameVersion
	plaintext[1] = byte(f.kind)

	binary.BigEndian.PutUint16(plaintext[2:4], f.seq)
	binary.BigEndian.PutUint16(plaintext[4:6], f.total)

	sealedAt := f.sealedAt
	if sealedAt.IsZero() {
		sealedAt = time.Now()
	}

	binary.BigEndian.PutUint64(plaintext[6:6+timeSize], uint64(sealedAt.Unix()))

	copy(plaintext[6+timeSize:headerSize], f.session[:])
	copy(plaintext[headerSize:], f.payload)

	out := make([]byte, nonceSize, nonceSize+len(plaintext)+s.sealAEAD.Overhead())
	if _, err := rand.Read(out[:nonceSize]); err != nil {
		return nil, fmt.Errorf("rendezvous: read nonce: %w", err)
	}

	return s.sealAEAD.Seal(out, out[:nonceSize], plaintext, nil), nil
}

func (s *sealer) open(sealed []byte) (frame, error) {
	if len(sealed) < overheadSize {
		return frame{}, ErrNotSealed
	}

	plaintext, err := s.openAEAD.Open(nil, sealed[:nonceSize], sealed[nonceSize:], nil)
	if err != nil {
		return frame{}, ErrNotSealed
	}

	// Past this point the bytes are authenticated, so a malformed frame is a
	// bug or a version mismatch on the other side, not a probe.
	if len(plaintext) < headerSize {
		return frame{}, errors.New("rendezvous: frame shorter than header")
	}

	if plaintext[0] != frameVersion {
		return frame{}, fmt.Errorf("rendezvous: unsupported frame version %d", plaintext[0])
	}

	f := frame{
		kind:  kind(plaintext[1]),
		seq:   binary.BigEndian.Uint16(plaintext[2:4]),
		total: binary.BigEndian.Uint16(plaintext[4:6]),
		// A value that wraps int64 just lands outside any freshness window.
		sealedAt: time.Unix(int64(binary.BigEndian.Uint64(plaintext[6:6+timeSize])), 0),
	}

	copy(f.nonce[:], sealed[:nonceSize])

	switch f.kind {
	case kindData, kindPoll:
	default:
		return frame{}, fmt.Errorf("rendezvous: unknown frame kind %d", f.kind)
	}

	copy(f.session[:], plaintext[6+timeSize:headerSize])
	f.payload = plaintext[headerSize:]

	if f.total == 0 || int(f.total) > MaxChunks {
		return frame{}, fmt.Errorf("rendezvous: chunk count %d out of range", f.total)
	}

	if f.seq >= f.total {
		return frame{}, fmt.Errorf("rendezvous: chunk %d of %d out of range", f.seq, f.total)
	}

	return f, nil
}

// newSessionID returns the identifier that ties the messages of one exchange
// together. It is carried inside the sealed frame, not in the carrier, so an
// observer cannot group the messages of one exchange by reading it.
func newSessionID() ([sessionIDSize]byte, error) {
	var id [sessionIDSize]byte

	if _, err := rand.Read(id[:]); err != nil {
		return id, fmt.Errorf("rendezvous: read session ID: %w", err)
	}

	return id, nil
}

// split cuts a payload into chunks of at most [MaxChunkPayload] bytes. An
// empty payload still yields one chunk, so an exchange always has something to
// send.
func split(payload []byte) ([][]byte, error) {
	if len(payload) > MaxPayload {
		return nil, fmt.Errorf("%w: %d bytes exceeds %d", ErrPayloadTooLarge, len(payload), MaxPayload)
	}

	if len(payload) == 0 {
		return [][]byte{{}}, nil
	}

	chunks := make([][]byte, 0, (len(payload)+MaxChunkPayload-1)/MaxChunkPayload)
	for start := 0; start < len(payload); start += MaxChunkPayload {
		end := min(start+MaxChunkPayload, len(payload))
		chunks = append(chunks, payload[start:end])
	}

	return chunks, nil
}

// assembler collects the chunks of one payload, in any order, tolerating
// duplicates from carrier retransmissions.
type assembler struct {
	chunks [][]byte
	filled int
}

func newAssembler(total uint16) *assembler {
	return &assembler{chunks: make([][]byte, total)}
}

// add stores a chunk and reports whether the payload is now complete.
func (a *assembler) add(seq uint16, payload []byte) (bool, error) {
	if int(seq) >= len(a.chunks) {
		return false, fmt.Errorf("rendezvous: chunk %d of %d out of range", seq, len(a.chunks))
	}

	if a.chunks[seq] == nil {
		a.chunks[seq] = append([]byte(nil), payload...)
		a.filled++
	}

	return a.filled == len(a.chunks), nil
}

// payload returns the assembled payload. It is only valid once add has
// reported completion.
func (a *assembler) payload() []byte {
	var size int
	for _, c := range a.chunks {
		size += len(c)
	}

	out := make([]byte, 0, size)
	for _, c := range a.chunks {
		out = append(out, c...)
	}

	return out
}
