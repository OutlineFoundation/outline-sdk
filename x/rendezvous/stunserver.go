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
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.getoutline.org/sdk/x/stun"
)

// STUNServerConfig configures [NewSTUNServer].
type STUNServerConfig struct {
	// Secret is the shared secret. Required, and must match the client's.
	Secret []byte

	// Handler produces the response to a rendezvous request. Required.
	//
	// It runs off the read path, so it may be slow without making the server's
	// response timing depend on it.
	Handler Handler

	// AttrType is the attribute that carries the payload. Defaults to
	// [DefaultAttrType] and must match the client's.
	AttrType stun.AttrType

	// Software sets a SOFTWARE attribute on responses. Empty omits it, which
	// is what most STUN servers do.
	Software string

	// Fingerprint adds a FINGERPRINT attribute to responses. Defaults to
	// false, matching a plain STUN server answering a Binding Request.
	Fingerprint bool

	// SessionTTL is how long a half-finished exchange and a produced response
	// are kept. Defaults to 30s.
	SessionTTL time.Duration

	// HandlerTimeout bounds one handler run. Defaults to 15s.
	HandlerTimeout time.Duration

	// MaxSessions bounds concurrent exchanges, so a peer holding the key
	// cannot make the server buffer without limit. Defaults to 4096.
	//
	// One exchange holds about [MaxPayload] at a time, its request or its
	// response, so the bound on what key holders can make the server buffer is
	// MaxSessions times that: 256 MiB at the default. Lower it on a small
	// host.
	MaxSessions int

	// MaxClockSkew is how far the time sealed into a client's message may
	// differ from the server's clock. A message outside that window gets the
	// ordinary response, as does one the server has already seen inside it, so
	// a recorded exchange sent again reveals nothing. Defaults to 5 minutes.
	//
	// A client whose clock is off by more than this cannot complete an
	// exchange, and cannot tell why.
	MaxClockSkew time.Duration

	// Logger receives server-side diagnostics. Defaults to [slog.Default].
	//
	// Nothing above debug level is logged on a path a peer without the key
	// can reach, so logging cannot be driven by an outsider.
	Logger *slog.Logger
}

// maxSeenFrames bounds the replay cache. Only frames that open under the key
// and carry a fresh time enter it, so an outsider cannot fill it.
const maxSeenFrames = 1 << 16

// STUNServer answers STUN Binding Requests, and carries a rendezvous exchange
// for the clients that hold its secret.
//
// To anything that does not hold the secret it is an ordinary STUN server: it
// returns the reflexive address, it rejects an unknown comprehension-required
// attribute with a 420 as RFC 8489 requires, and it ignores what it cannot
// parse. A request whose carrier attribute does not open is served the same
// way, so neither the response nor its timing says whether the server is
// complicit. So is a recorded request sent again: each sealed message is
// accepted once, within [STUNServerConfig.MaxClockSkew] of when it was sealed.
//
// That memory is per server. Servers sharing a secret, as in a rotation, do
// not share it, so a message recorded on its way to one of them is still
// accepted once by each of the others while it is fresh.
type STUNServer struct {
	sealer         *sealer
	handler        Handler
	attrType       stun.AttrType
	software       string
	fingerprint    bool
	sessionTTL     time.Duration
	handlerTimeout time.Duration
	maxSessions    int
	maxClockSkew   time.Duration
	logger         *slog.Logger

	mu       sync.Mutex
	sessions map[[sessionIDSize]byte]*serverSession

	// seen is the replay cache: the nonce of every frame accepted, kept until
	// its time falls out of the freshness window and it is refused on that
	// ground instead.
	seen       map[[nonceSize]byte]time.Time
	seenPruned time.Time
}

// serverSession is the state of one exchange: the request being assembled, and
// the response once the handler has produced it.
type serverSession struct {
	expires time.Time

	request  *assembler
	started  bool
	response [][]byte
	failed   bool
}

// NewSTUNServer returns a server that carries rendezvous exchanges in STUN
// Binding transactions.
func NewSTUNServer(cfg STUNServerConfig) (*STUNServer, error) {
	if cfg.Handler == nil {
		return nil, errors.New("rendezvous: handler is required")
	}

	sealer, err := newSealer(cfg.Secret, roleServer)
	if err != nil {
		return nil, err
	}

	attrType := cfg.AttrType
	if attrType == 0 {
		attrType = DefaultAttrType
	}

	if !attrType.ComprehensionOptional() {
		return nil, fmt.Errorf("rendezvous: attribute %v is comprehension-required, "+
			"so the server would have to reject requests it cannot read", attrType)
	}

	s := &STUNServer{
		sealer:         sealer,
		handler:        cfg.Handler,
		attrType:       attrType,
		software:       cfg.Software,
		fingerprint:    cfg.Fingerprint,
		sessionTTL:     cmp(cfg.SessionTTL, 30*time.Second),
		handlerTimeout: cmp(cfg.HandlerTimeout, 15*time.Second),
		maxSessions:    cfg.MaxSessions,
		maxClockSkew:   cmp(cfg.MaxClockSkew, 5*time.Minute),
		logger:         cfg.Logger,
		sessions:       make(map[[sessionIDSize]byte]*serverSession),
		seen:           make(map[[nonceSize]byte]time.Time),
	}

	if s.maxSessions <= 0 {
		s.maxSessions = 4096
	}

	if s.logger == nil {
		s.logger = slog.Default()
	}

	return s, nil
}

// Serve reads requests from conn until ctx is done or a read fails
// permanently. It returns nil when ctx is done.
//
// Handlers started by this call get a context that ends when Serve does, and
// Serve waits for them before returning, so nothing it started outlives it. A
// handler that ignores its context holds Serve open.
func (s *STUNServer) Serve(ctx context.Context, conn net.PacketConn) error {
	var handlers sync.WaitGroup
	defer handlers.Wait()

	handlerCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	done := make(chan struct{})
	defer close(done)

	go func() {
		select {
		case <-ctx.Done():
			conn.SetReadDeadline(time.Now())
		case <-done:
		}
	}()

	buf := make([]byte, 1500)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}

			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}

			return fmt.Errorf("rendezvous: read: %w", err)
		}

		resp := s.handlePacket(handlerCtx, &handlers, buf[:n], from)
		if resp == nil {
			continue
		}

		if _, err := conn.WriteTo(resp, from); err != nil {
			if ctx.Err() != nil {
				return nil
			}

			s.logger.LogAttrs(ctx, slog.LevelDebug, "rendezvous: write failed", slog.Any("error", err))
		}
	}
}

// handlePacket returns the bytes to send back, or nil to stay silent as a STUN
// server does for anything that is not a Binding Request.
func (s *STUNServer) handlePacket(
	ctx context.Context,
	handlers *sync.WaitGroup,
	packet []byte,
	from net.Addr,
) []byte {
	var req stun.Message
	if err := req.UnmarshalBinary(packet); err != nil {
		// Not STUN, or malformed. A STUN server shares its port with other
		// protocols, so silence is the correct response.
		return nil
	}

	if req.Type != stun.BindingRequest {
		// Indications and responses get no reply.
		return nil
	}

	// An unknown comprehension-required attribute must be rejected, which is
	// the behaviour a prober comparing us against a real server would check.
	if unknown := unknownComprehensionRequired(&req); len(unknown) > 0 {
		resp := stun.Message{
			Type:          stun.BindingErrorResponse,
			TransactionID: req.TransactionID,
			Fingerprint:   s.fingerprint,
		}

		if err := resp.AppendErrorCode(stun.CodeUnknownAttribute, "Unknown Attribute"); err != nil {
			return nil
		}

		resp.AppendUnknownAttributes(unknown)

		raw, err := resp.MarshalBinary()
		if err != nil {
			return nil
		}

		return raw
	}

	resp := stun.Message{
		Type:          stun.BindingSuccessResponse,
		TransactionID: req.TransactionID,
		Fingerprint:   s.fingerprint,
	}

	if addr, ok := addrPort(from); ok {
		if err := resp.AppendXORMappedAddress(addr); err != nil {
			return nil
		}
	}

	if s.software != "" {
		resp.Add(stun.AttrSoftware, []byte(s.software))
	}

	// Everything above is what any client gets. Below is the only difference,
	// and only a holder of the secret can reach it.
	if sealed, ok := req.Get(s.attrType); ok {
		if value := s.serveRendezvous(ctx, handlers, sealed); value != nil {
			resp.Add(s.attrType, value)
		}
	}

	raw, err := resp.MarshalBinary()
	if err != nil {
		s.logger.LogAttrs(ctx, slog.LevelWarn, "rendezvous: marshal response failed", slog.Any("error", err))
		return nil
	}

	return raw
}

// serveRendezvous returns the attribute value to add to the response, or nil
// to leave the response as an ordinary one.
func (s *STUNServer) serveRendezvous(ctx context.Context, handlers *sync.WaitGroup, sealed []byte) []byte {
	f, err := s.sealer.open(sealed)
	if err != nil {
		// Either not ours or tampered with. Either way the caller sends the
		// ordinary response, which is what makes probing uninformative.
		return nil
	}

	if !s.admit(ctx, f) {
		// A replay, or a clock too far from ours. Same ordinary response.
		return nil
	}

	switch f.kind {
	case kindData:
		s.acceptChunk(ctx, handlers, f)
		// A request chunk is acknowledged by the ordinary response. The
		// response arrives through a later poll, so the server never holds a
		// reply open while the handler runs.
		return nil
	case kindPoll:
		chunk, total, ok := s.responseChunk(f.session, f.seq)
		if !ok {
			return nil
		}

		value, err := s.sealer.seal(frame{
			kind:    kindData,
			seq:     f.seq,
			total:   total,
			session: f.session,
			payload: chunk,
		})
		if err != nil {
			s.logger.LogAttrs(ctx, slog.LevelWarn, "rendezvous: seal response chunk failed", slog.Any("error", err))
			return nil
		}

		return value
	default:
		return nil
	}
}

// admit reports whether an opened frame is fresh and seen for the first time,
// and remembers it so it is not admitted again.
//
// A carrier retransmission repeats the sealed bytes, so it is refused here
// too. That costs nothing: a retransmitted request chunk was already taken,
// and a client whose poll went unanswered polls again under a new nonce.
func (s *STUNServer) admit(ctx context.Context, f frame) bool {
	now := time.Now()
	if age := now.Sub(f.sealedAt); age > s.maxClockSkew || age < -s.maxClockSkew {
		s.logger.LogAttrs(ctx, slog.LevelDebug, "rendezvous: message outside clock skew window",
			slog.Duration("age", age), slog.Duration("limit", s.maxClockSkew))

		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, replayed := s.seen[f.nonce]; replayed {
		return false
	}

	if len(s.seen) >= maxSeenFrames || now.Sub(s.seenPruned) > s.maxClockSkew {
		for nonce, expires := range s.seen {
			if now.After(expires) {
				delete(s.seen, nonce)
			}
		}

		s.seenPruned = now
	}

	if len(s.seen) >= maxSeenFrames {
		// Refuse rather than forget: forgetting is what a replay needs.
		return false
	}

	// The sealed time is truncated to the second, hence the extra one.
	s.seen[f.nonce] = f.sealedAt.Add(s.maxClockSkew + time.Second)

	return true
}

func (s *STUNServer) acceptChunk(ctx context.Context, handlers *sync.WaitGroup, f frame) {
	s.mu.Lock()

	sess, ok := s.sessions[f.session]
	if !ok {
		s.evictExpiredLocked()

		if len(s.sessions) >= s.maxSessions {
			s.mu.Unlock()
			s.logger.LogAttrs(ctx, slog.LevelWarn, "rendezvous: session limit reached, dropping exchange",
				slog.Int("limit", s.maxSessions))

			return
		}

		sess = &serverSession{request: newAssembler(f.total)}
		s.sessions[f.session] = sess
	}

	sess.expires = time.Now().Add(s.sessionTTL)
	if sess.started {
		// Already handed to the handler; this is a retransmission.
		s.mu.Unlock()
		return
	}

	complete, err := sess.request.add(f.seq, f.payload)
	if err != nil || !complete {
		s.mu.Unlock()

		if err != nil {
			s.logger.LogAttrs(ctx, slog.LevelWarn, "rendezvous: bad request chunk", slog.Any("error", err))
		}

		return
	}

	sess.started = true
	request := sess.request.payload()
	sess.request = nil
	session := f.session

	s.mu.Unlock()

	// Run off the read path. The read loop keeps answering at the same speed
	// whatever the handler does, which is what keeps a complicit server's
	// timing indistinguishable from a plain one's.
	handlers.Add(1)

	go func() {
		defer handlers.Done()
		s.runHandler(ctx, session, request)
	}()
}

func (s *STUNServer) runHandler(ctx context.Context, session [sessionIDSize]byte, request []byte) {
	// ctx is the one Serve runs under, not a per-packet one: the handler
	// outlives the transaction that triggered it, but not the server.
	ctx, cancel := context.WithTimeout(ctx, s.handlerTimeout)
	defer cancel()

	response, err := s.handler.HandleRendezvous(ctx, request)
	var chunks [][]byte
	if err == nil {
		chunks, err = split(response)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[session]
	if !ok {
		// Expired while the handler ran.
		return
	}

	sess.expires = time.Now().Add(s.sessionTTL)

	if err != nil {
		// Keep answering as an ordinary server. From outside, a failed handler
		// and a slow one are the same thing; the client times out.
		sess.failed = true
		s.logger.LogAttrs(ctx, slog.LevelWarn, "rendezvous: handler failed", slog.Any("error", err))
		return
	}

	sess.response = chunks
}

// responseChunk returns one chunk of a prepared response, the total number of
// chunks, and whether the response is ready.
func (s *STUNServer) responseChunk(session [sessionIDSize]byte, seq uint16) ([]byte, uint16, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	sess, ok := s.sessions[session]
	if !ok || sess.failed || sess.response == nil {
		return nil, 0, false
	}

	sess.expires = time.Now().Add(s.sessionTTL)
	if int(seq) >= len(sess.response) {
		return nil, 0, false
	}

	return sess.response[seq], uint16(len(sess.response)), true
}

func (s *STUNServer) evictExpiredLocked() {
	now := time.Now()
	for id, sess := range s.sessions {
		if now.After(sess.expires) {
			delete(s.sessions, id)
		}
	}
}

// comprehensionRequiredKnown is the set of comprehension-required attributes a
// Binding server understands. Anything else in that range must draw a 420.
var comprehensionRequiredKnown = map[stun.AttrType]bool{
	stun.AttrMappedAddress:     true,
	stun.AttrUsername:          true,
	stun.AttrMessageIntegrity:  true,
	stun.AttrErrorCode:         true,
	stun.AttrUnknownAttributes: true,
	stun.AttrRealm:             true,
	stun.AttrNonce:             true,
	stun.AttrXORMappedAddress:  true,
	0x001c:                     true, // MESSAGE-INTEGRITY-SHA256
	0x001d:                     true, // PASSWORD-ALGORITHM
	0x001e:                     true, // USERHASH
}

func unknownComprehensionRequired(m *stun.Message) []stun.AttrType {
	var unknown []stun.AttrType

	for _, a := range m.Attributes {
		if a.Type.ComprehensionOptional() || comprehensionRequiredKnown[a.Type] {
			continue
		}
		unknown = append(unknown, a.Type)
	}

	return unknown
}

func addrPort(addr net.Addr) (netip.AddrPort, bool) {
	if udp, ok := addr.(*net.UDPAddr); ok {
		ap := udp.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), ap.IsValid()
	}

	ap, err := netip.ParseAddrPort(addr.String())
	if err != nil {
		return netip.AddrPort{}, false
	}

	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), true
}
