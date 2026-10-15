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
Package rendezvous delivers a small payload between a client and a server over
a channel that is expensive for a censor to block, so the client can learn how
to reach a usable relay.

A rendezvous carries no session traffic. It is a mailbox: the client hands over
a few hundred bytes, gets a few hundred bytes back, and the channel steps
aside. Throughput belongs to whatever transport the exchange sets up.

# Strategies

[Client] is the interface a strategy implements. This package provides one
strategy, carried in STUN Binding transactions ([NewSTUNClient] and
[NewSTUNServer]), and an optional endpoint rotation ([DeriveIndex]) for
operators who run the server on more than one host.

# Invariants a strategy must hold

Every strategy here is bound by three rules, which are the reason a rendezvous
is worth building separately from a transport:

Stay ordinary for the uninitiated. A peer without the key must get the
carrier's normal service, with no difference in response shape, size, or
timing. This is what makes active probing uninformative.

Respect the carrier's temporal signature. The exchange must fit the volume and
duration the carrier normally shows. A carrier used past that point stops
providing cover, however well each message is formed.

Encrypt and authenticate the payload. The carrier provides cover, not secrecy.

# Status

Experimental, and unmeasured against a real censor. The payload is sealed and
the STUN server answers probes as a plain STUN server, but the timing and
sequence of the exchange have not been compared against real WebRTC setup
traffic. Treat it as something to measure, not as something that works.
*/
package rendezvous

import "context"

// Client exchanges one rendezvous payload with a server.
//
// Exchange is a single round trip from the caller's point of view, whatever
// number of carrier messages the strategy needs underneath. Implementations
// are safe for concurrent use.
type Client interface {
	// Exchange sends request and returns the server's response.
	Exchange(ctx context.Context, request []byte) (response []byte, err error)
}

// Handler produces the response to a rendezvous request, server-side.
//
// A handler may be slow: the strategy is expected to keep the carrier's
// response timing independent of how long the handler takes, so a handler that
// sets up a relay session does not make the server distinguishable from an
// ordinary one.
type Handler interface {
	HandleRendezvous(ctx context.Context, request []byte) (response []byte, err error)
}

// HandlerFunc adapts a function to [Handler].
type HandlerFunc func(ctx context.Context, request []byte) ([]byte, error)

// HandleRendezvous implements [Handler].
func (f HandlerFunc) HandleRendezvous(ctx context.Context, request []byte) ([]byte, error) {
	return f(ctx, request)
}
