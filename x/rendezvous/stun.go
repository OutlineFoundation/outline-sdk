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
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/x/stun"
)

// DefaultAttrType is the comprehension-optional attribute type the carrier
// uses by default. It sits in the unassigned part of the range, so a compliant
// server that does not hold the key ignores it and answers normally.
//
// Deployments should pick their own value: a single well-known type is
// something a censor can filter on directly.
const DefaultAttrType = stun.AttrType(0x8ad0)

// STUNClientConfig configures [NewSTUNClient].
type STUNClientConfig struct {
	// Endpoint reaches the rendezvous server. Required.
	Endpoint transport.PacketEndpoint

	// Secret is the shared secret. Both sides derive their keys from it.
	// Required.
	Secret []byte

	// AttrType is the attribute that carries the payload. It must be
	// comprehension-optional, so a server without the key still answers.
	// Defaults to [DefaultAttrType].
	AttrType stun.AttrType

	// Software sets a SOFTWARE attribute. Empty omits it. A value that no real
	// client sends is a fingerprint, so either match the client being imitated
	// or send nothing.
	Software string

	// Fingerprint adds a FINGERPRINT attribute, as WebRTC clients do.
	// Defaults to true.
	Fingerprint *bool

	// Timeout bounds one carrier message, after which it is retransmitted.
	// Defaults to 500ms.
	Timeout time.Duration

	// Attempts is how many times one message is sent before giving up.
	// Defaults to 3.
	Attempts int

	// PollInterval is the first wait before asking again for a response chunk
	// the server has not produced yet. It backs off from there. Defaults to
	// 50ms.
	PollInterval time.Duration

	// PollTimeout is how long to keep asking for a response chunk the server
	// does not produce. A server that does not hold the secret, or whose
	// handler failed, answers every poll as an ordinary STUN server, so
	// without this bound only the context would end the exchange. Defaults to
	// 30s.
	PollTimeout time.Duration
}

type stunClient struct {
	endpoint     transport.PacketEndpoint
	sealer       *sealer
	attrType     stun.AttrType
	software     string
	fingerprint  bool
	timeout      time.Duration
	attempts     int
	pollInterval time.Duration
	pollTimeout  time.Duration
}

var _ Client = (*stunClient)(nil)

// NewSTUNClient returns a [Client] that carries the exchange in STUN Binding
// transactions to a complicit server.
//
// On the wire the exchange is an ordinary STUN Binding Request and its Success
// Response, which is how a WebRTC client starts. The payload rides in a
// comprehension-optional attribute, so the same request sent to any other
// compliant STUN server gets a normal reflexive-address response and nothing
// else happens.
//
// The exchange costs one transaction per request chunk, then one per response
// chunk. A few hundred bytes each way is a handful of messages, which is the
// volume a real client's setup shows. Carrying more than that defeats the
// cover.
//
// Each message carries the time it was sealed, which the server checks against
// [STUNServerConfig.MaxClockSkew]. A client whose clock is further off than
// that gets ordinary responses and the exchange times out.
func NewSTUNClient(cfg STUNClientConfig) (Client, error) {
	if cfg.Endpoint == nil {
		return nil, errors.New("rendezvous: endpoint is required")
	}

	sealer, err := newSealer(cfg.Secret, roleClient)
	if err != nil {
		return nil, err
	}

	attrType := cfg.AttrType
	if attrType == 0 {
		attrType = DefaultAttrType
	}

	if !attrType.ComprehensionOptional() {
		return nil, fmt.Errorf("rendezvous: attribute %v is comprehension-required, "+
			"so a server without the key would reject the message", attrType)
	}

	fingerprint := true
	if cfg.Fingerprint != nil {
		fingerprint = *cfg.Fingerprint
	}

	c := &stunClient{
		endpoint:     cfg.Endpoint,
		sealer:       sealer,
		attrType:     attrType,
		software:     cfg.Software,
		fingerprint:  fingerprint,
		timeout:      cmp(cfg.Timeout, 500*time.Millisecond),
		attempts:     cfg.Attempts,
		pollInterval: cmp(cfg.PollInterval, 50*time.Millisecond),
		pollTimeout:  cmp(cfg.PollTimeout, 30*time.Second),
	}

	if c.attempts <= 0 {
		c.attempts = 3
	}

	return c, nil
}

func cmp(value, fallback time.Duration) time.Duration {
	if value <= 0 {
		return fallback
	}

	return value
}

// Exchange implements [Client].Exchange.
func (c *stunClient) Exchange(ctx context.Context, request []byte) ([]byte, error) {
	chunks, err := split(request)
	if err != nil {
		return nil, err
	}

	session, err := newSessionID()
	if err != nil {
		return nil, err
	}

	// One connection for the whole exchange, so every message shares a
	// four-tuple the way a real client's setup traffic does.
	conn, err := c.endpoint.ConnectPacket(ctx)
	if err != nil {
		return nil, fmt.Errorf("rendezvous: connect: %w", err)
	}
	defer conn.Close()

	// Close the connection when the context ends, to release a blocked read.
	// Closing, unlike a deadline, cannot be undone by the deadline the next
	// read sets.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	for i, chunk := range chunks {
		f := frame{kind: kindData, seq: uint16(i), total: uint16(len(chunks)), session: session, payload: chunk}

		if _, err := c.transact(ctx, conn, f); err != nil {
			return nil, fmt.Errorf("rendezvous: send request chunk %d/%d: %w", i+1, len(chunks), err)
		}
	}

	return c.collect(ctx, conn, session)
}

// collect polls for the response chunks. The server answers a poll it cannot
// satisfy with a plain Binding Response, so a client waiting on a slow handler
// and a probe that holds no key see the same thing.
func (c *stunClient) collect(ctx context.Context, conn net.Conn, session [sessionIDSize]byte) ([]byte, error) {
	var (
		asm   *assembler
		total uint16 = 1
		wait         = c.pollInterval
		// waitingSince is when the last progress was made.
		waitingSince = time.Now()
	)

	for seq := uint16(0); seq < total; {
		f := frame{kind: kindPoll, seq: seq, total: total, session: session}

		resp, err := c.transact(ctx, conn, f)
		if err != nil {
			return nil, fmt.Errorf("rendezvous: poll response chunk %d: %w", seq, err)
		}

		sealed, ok := resp.Get(c.attrType)
		if !ok {
			// Not ready yet. Back off, bounded, and ask again.
			if time.Since(waitingSince) > c.pollTimeout {
				return nil, fmt.Errorf("rendezvous: no response chunk %d after %v: %w",
					seq, c.pollTimeout, ErrNoResponse)
			}

			if err := sleep(ctx, wait); err != nil {
				return nil, fmt.Errorf("rendezvous: waiting for response chunk %d: %w", seq, err)
			}

			wait = min(wait*3/2, time.Second)

			continue
		}

		got, err := c.sealer.open(sealed)
		if err != nil {
			return nil, fmt.Errorf("rendezvous: open response chunk %d: %w", seq, err)
		}

		if got.kind != kindData {
			return nil, fmt.Errorf("rendezvous: response chunk %d has frame kind %d", seq, got.kind)
		}

		if got.session != session {
			// Not ours. A server under load may answer a stale transaction.
			if time.Since(waitingSince) > c.pollTimeout {
				return nil, fmt.Errorf("rendezvous: no response chunk %d after %v: %w",
					seq, c.pollTimeout, ErrNoResponse)
			}

			continue
		}

		if asm == nil {
			total = got.total
			asm = newAssembler(total)
		}

		complete, err := asm.add(got.seq, got.payload)
		if err != nil {
			return nil, err
		}

		if complete {
			return asm.payload(), nil
		}

		seq = got.seq + 1
		wait = c.pollInterval
		waitingSince = time.Now()
	}

	return nil, errors.New("rendezvous: response incomplete")
}

// transact sends one frame as a Binding Request and returns the Success
// Response, retransmitting under the same transaction ID as RFC 8489 expects.
func (c *stunClient) transact(ctx context.Context, conn net.Conn, f frame) (*stun.Message, error) {
	sealed, err := c.sealer.seal(f)
	if err != nil {
		return nil, err
	}

	txID, err := stun.NewTransactionID()
	if err != nil {
		return nil, err
	}

	req := stun.Message{Type: stun.BindingRequest, TransactionID: txID, Fingerprint: c.fingerprint}
	if c.software != "" {
		req.Add(stun.AttrSoftware, []byte(c.software))
	}

	req.Add(c.attrType, sealed)
	raw, err := req.MarshalBinary()
	if err != nil {
		return nil, err
	}

	buf := make([]byte, 1500)
	var lastErr error
	for range c.attempts {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		if _, err := conn.Write(raw); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}

			return nil, fmt.Errorf("write: %w", err)
		}

		deadline := time.Now().Add(c.timeout)
		if err := conn.SetReadDeadline(deadline); err != nil {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return nil, ctxErr
			}

			return nil, fmt.Errorf("set read deadline: %w", err)
		}

		for {
			n, err := conn.Read(buf)
			if err != nil {
				lastErr = err
				break
			}

			var resp stun.Message
			if err := resp.UnmarshalBinary(buf[:n]); err != nil {
				// Something else on the socket. Keep waiting for ours.
				continue
			}

			if resp.TransactionID != txID {
				continue
			}

			if resp.Type != stun.BindingSuccessResponse {
				return nil, fmt.Errorf("server returned message type 0x%04x", uint16(resp.Type))
			}

			return &resp, nil
		}
	}

	if err := ctx.Err(); err != nil {
		return nil, err
	}

	return nil, fmt.Errorf("no response after %d attempts: %w", c.attempts, lastErr)
}

func sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
