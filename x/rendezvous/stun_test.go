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
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/x/stun"
)

// startServer runs a STUN rendezvous server on loopback and returns its
// address.
func startServer(t *testing.T, cfg STUNServerConfig) string {
	t.Helper()
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	server, err := NewSTUNServer(cfg)
	require.NoError(t, err)

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(ctx, conn)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
		conn.Close()
	})
	return conn.LocalAddr().String()
}

func newClient(t *testing.T, addr string, cfg STUNClientConfig) Client {
	t.Helper()
	cfg.Endpoint = &transport.UDPEndpoint{Address: addr}
	if cfg.Timeout == 0 {
		cfg.Timeout = 200 * time.Millisecond
	}
	if cfg.PollInterval == 0 {
		cfg.PollInterval = 5 * time.Millisecond
	}
	client, err := NewSTUNClient(cfg)
	require.NoError(t, err)
	return client
}

func upper(_ context.Context, request []byte) ([]byte, error) {
	return bytes.ToUpper(request), nil
}

func TestExchangeSmallPayload(t *testing.T) {
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: HandlerFunc(upper)})
	client := newClient(t, addr, STUNClientConfig{Secret: testSecret})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := client.Exchange(ctx, []byte("hello relay"))
	require.NoError(t, err)
	require.Equal(t, []byte("HELLO RELAY"), resp)
}

func TestExchangeEmptyPayloads(t *testing.T) {
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: HandlerFunc(upper)})
	client := newClient(t, addr, STUNClientConfig{Secret: testSecret})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := client.Exchange(ctx, nil)
	require.NoError(t, err)
	require.Empty(t, resp)
}

func TestExchangeMultiChunkBothWays(t *testing.T) {
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: HandlerFunc(upper)})
	client := newClient(t, addr, STUNClientConfig{Secret: testSecret})

	request := make([]byte, 3*MaxChunkPayload+100)
	for i := range request {
		request[i] = 'a' + byte(i%26)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resp, err := client.Exchange(ctx, request)
	require.NoError(t, err)
	require.Equal(t, bytes.ToUpper(request), resp)
}

func TestExchangeWaitsForSlowHandler(t *testing.T) {
	slow := HandlerFunc(func(ctx context.Context, request []byte) ([]byte, error) {
		select {
		case <-time.After(300 * time.Millisecond):
			return upper(ctx, request)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	})
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: slow})
	client := newClient(t, addr, STUNClientConfig{Secret: testSecret})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	start := time.Now()
	resp, err := client.Exchange(ctx, []byte("slow"))
	require.NoError(t, err)
	require.Equal(t, []byte("SLOW"), resp)
	require.GreaterOrEqual(t, time.Since(start), 300*time.Millisecond)
}

func TestExchangeHandlerFailureTimesOut(t *testing.T) {
	failing := HandlerFunc(func(context.Context, []byte) ([]byte, error) {
		return nil, errors.New("no relay available")
	})
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: failing})
	client := newClient(t, addr, STUNClientConfig{Secret: testSecret})

	// The server keeps answering as an ordinary STUN server, so the only
	// signal the client gets is the deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := client.Exchange(ctx, []byte("x"))
	require.ErrorIs(t, err, context.DeadlineExceeded)
}

func TestExchangeWrongSecretTimesOut(t *testing.T) {
	var handled atomic.Int32
	counting := HandlerFunc(func(ctx context.Context, request []byte) ([]byte, error) {
		handled.Add(1)
		return upper(ctx, request)
	})
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: counting})
	client := newClient(t, addr, STUNClientConfig{Secret: []byte("not the secret")})

	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	_, err := client.Exchange(ctx, []byte("x"))
	require.Error(t, err)
	require.Zero(t, handled.Load(), "the handler must never see a request it cannot open")
}

func TestExchangeConcurrentSessions(t *testing.T) {
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: HandlerFunc(upper)})
	client := newClient(t, addr, STUNClientConfig{Secret: testSecret})

	const n = 16
	errs := make(chan error, n)
	for i := range n {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			request := bytes.Repeat([]byte{'a' + byte(i)}, MaxChunkPayload+i)
			resp, err := client.Exchange(ctx, request)
			if err == nil && !bytes.Equal(resp, bytes.ToUpper(request)) {
				err = errors.New("response does not match request")
			}
			errs <- err
		}()
	}
	for range n {
		require.NoError(t, <-errs)
	}
}

// rawBinding sends one Binding Request as a client without the secret would,
// and returns the parsed response.
func rawBinding(t *testing.T, addr string, req stun.Message) stun.Message {
	t.Helper()
	conn, err := net.Dial("udp", addr)
	require.NoError(t, err)
	defer conn.Close()

	txID, err := stun.NewTransactionID()
	require.NoError(t, err)
	req.TransactionID = txID
	raw, err := req.MarshalBinary()
	require.NoError(t, err)
	_, err = conn.Write(raw)
	require.NoError(t, err)

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buf := make([]byte, 1500)
	n, err := conn.Read(buf)
	require.NoError(t, err)

	var resp stun.Message
	require.NoError(t, resp.UnmarshalBinary(buf[:n]))
	require.Equal(t, txID, resp.TransactionID)
	return resp
}

// TestServerIsAnOrdinarySTUNServer covers what a peer without the secret can
// observe. Each case must look like a plain RFC 8489 server.
func TestServerIsAnOrdinarySTUNServer(t *testing.T) {
	var handled atomic.Int32
	counting := HandlerFunc(func(ctx context.Context, request []byte) ([]byte, error) {
		handled.Add(1)
		return upper(ctx, request)
	})
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: counting})

	t.Run("plain binding request gets the reflexive address", func(t *testing.T) {
		resp := rawBinding(t, addr, stun.Message{Type: stun.BindingRequest, Fingerprint: true})
		require.Equal(t, stun.BindingSuccessResponse, resp.Type)
		mapped, err := resp.XORMappedAddress()
		require.NoError(t, err)
		require.True(t, mapped.Addr().IsLoopback())
		require.NotZero(t, mapped.Port())
		_, hasCovert := resp.Get(DefaultAttrType)
		require.False(t, hasCovert)
	})

	t.Run("garbage in the carrier attribute gets the ordinary response", func(t *testing.T) {
		req := stun.Message{Type: stun.BindingRequest, Fingerprint: true}
		probe := make([]byte, 200)
		_, err := rand.Read(probe)
		require.NoError(t, err)
		req.Add(DefaultAttrType, probe)

		resp := rawBinding(t, addr, req)
		require.Equal(t, stun.BindingSuccessResponse, resp.Type)
		_, err = resp.XORMappedAddress()
		require.NoError(t, err)
		_, hasCovert := resp.Get(DefaultAttrType)
		require.False(t, hasCovert)
		require.Zero(t, handled.Load())
	})

	t.Run("unknown comprehension-required attribute draws a 420", func(t *testing.T) {
		req := stun.Message{Type: stun.BindingRequest}
		req.Add(stun.AttrType(0x0042), []byte{1, 2, 3, 4})

		resp := rawBinding(t, addr, req)
		require.Equal(t, stun.BindingErrorResponse, resp.Type)
		code, _, err := resp.ErrorCode()
		require.NoError(t, err)
		require.Equal(t, stun.CodeUnknownAttribute, code)
		unknown, ok := resp.UnknownAttributes()
		require.True(t, ok)
		require.Equal(t, []stun.AttrType{0x0042}, unknown)
	})

	t.Run("unknown comprehension-optional attribute is ignored", func(t *testing.T) {
		req := stun.Message{Type: stun.BindingRequest}
		req.Add(stun.AttrType(0x8042), []byte{1, 2, 3, 4})
		resp := rawBinding(t, addr, req)
		require.Equal(t, stun.BindingSuccessResponse, resp.Type)
	})

	t.Run("non-STUN datagram gets no reply", func(t *testing.T) {
		conn, err := net.Dial("udp", addr)
		require.NoError(t, err)
		defer conn.Close()
		_, err = conn.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		require.NoError(t, err)
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(200*time.Millisecond)))
		_, err = conn.Read(make([]byte, 100))
		var netErr net.Error
		require.ErrorAs(t, err, &netErr)
		require.True(t, netErr.Timeout())
	})
}

func TestClientRejectsComprehensionRequiredAttr(t *testing.T) {
	_, err := NewSTUNClient(STUNClientConfig{
		Endpoint: &transport.UDPEndpoint{Address: "127.0.0.1:1"},
		Secret:   testSecret,
		AttrType: 0x0042,
	})
	require.Error(t, err)
}

func TestServerRejectsComprehensionRequiredAttr(t *testing.T) {
	_, err := NewSTUNServer(STUNServerConfig{Secret: testSecret, Handler: HandlerFunc(upper), AttrType: 0x0042})
	require.Error(t, err)
}

func TestExchangeCancelled(t *testing.T) {
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: HandlerFunc(func(ctx context.Context, _ []byte) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	})})
	client := newClient(t, addr, STUNClientConfig{Secret: testSecret})

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()
	_, err := client.Exchange(ctx, []byte("x"))
	require.ErrorIs(t, err, context.Canceled)
}

// covertBinding sends one sealed frame in a Binding Request and returns the
// carrier attribute of the response, if any.
func covertBinding(t *testing.T, addr string, sealed []byte) ([]byte, bool) {
	t.Helper()
	req := stun.Message{Type: stun.BindingRequest, Fingerprint: true}
	req.Add(DefaultAttrType, sealed)
	resp := rawBinding(t, addr, req)
	require.Equal(t, stun.BindingSuccessResponse, resp.Type)

	return resp.Get(DefaultAttrType)
}

// TestServerRefusesReplay covers a censor that records a client's exchange and
// sends the packets again: the server must answer as a plain STUN server and
// must not run the handler a second time.
func TestServerRefusesReplay(t *testing.T) {
	var handled atomic.Int32
	counting := HandlerFunc(func(ctx context.Context, request []byte) ([]byte, error) {
		handled.Add(1)
		return upper(ctx, request)
	})
	// A short TTL lets the test replay against an expired session too.
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: counting, SessionTTL: 100 * time.Millisecond})

	client, err := newSealer(testSecret, roleClient)
	require.NoError(t, err)
	session, err := newSessionID()
	require.NoError(t, err)

	data, err := client.seal(frame{kind: kindData, seq: 0, total: 1, session: session, payload: []byte("x")})
	require.NoError(t, err)
	_, covert := covertBinding(t, addr, data)
	require.False(t, covert, "a request chunk is acknowledged by the ordinary response")

	// Poll with fresh frames until the handler's response is ready, keeping
	// the one that was answered: that is the packet a censor would replay.
	var answered []byte
	require.Eventually(t, func() bool {
		poll, err := client.seal(frame{kind: kindPoll, seq: 0, total: 1, session: session})
		require.NoError(t, err)
		_, ok := covertBinding(t, addr, poll)
		answered = poll

		return ok
	}, 2*time.Second, 5*time.Millisecond)

	_, covert = covertBinding(t, addr, answered)
	require.False(t, covert, "a replayed poll must get the ordinary response")

	// Once the session is gone, replaying the whole exchange must not bring
	// it back.
	time.Sleep(200 * time.Millisecond)
	_, covert = covertBinding(t, addr, data)
	require.False(t, covert)
	_, covert = covertBinding(t, addr, answered)
	require.False(t, covert)
	time.Sleep(50 * time.Millisecond)
	require.EqualValues(t, 1, handled.Load(), "a replayed request must not reach the handler")
}

func TestServerRefusesStaleAndFutureFrames(t *testing.T) {
	var handled atomic.Int32
	counting := HandlerFunc(func(ctx context.Context, request []byte) ([]byte, error) {
		handled.Add(1)
		return upper(ctx, request)
	})
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: counting, MaxClockSkew: time.Minute})

	client, err := newSealer(testSecret, roleClient)
	require.NoError(t, err)

	for _, offset := range []time.Duration{-2 * time.Minute, 2 * time.Minute} {
		session, err := newSessionID()
		require.NoError(t, err)
		data, err := client.seal(frame{
			kind: kindData, seq: 0, total: 1, session: session, payload: []byte("x"),
			sealedAt: time.Now().Add(offset),
		})
		require.NoError(t, err)
		_, covert := covertBinding(t, addr, data)
		require.False(t, covert)
	}

	time.Sleep(50 * time.Millisecond)
	require.Zero(t, handled.Load())
}

// TestClientRejectsReflectedFrame covers an on-path attacker that answers a
// poll with the carrier attribute the client itself sent.
func TestClientRejectsReflectedFrame(t *testing.T) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer conn.Close()

	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			var req stun.Message
			if req.UnmarshalBinary(buf[:n]) != nil {
				continue
			}
			resp := stun.Message{Type: stun.BindingSuccessResponse, TransactionID: req.TransactionID}
			if sealed, ok := req.Get(DefaultAttrType); ok {
				resp.Add(DefaultAttrType, sealed)
			}
			raw, err := resp.MarshalBinary()
			if err != nil {
				continue
			}
			conn.WriteTo(raw, from)
		}
	}()

	client := newClient(t, conn.LocalAddr().String(), STUNClientConfig{Secret: testSecret})
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, err = client.Exchange(ctx, []byte("x"))
	require.ErrorIs(t, err, ErrNotSealed)
}

// TestExchangePollTimeout checks the exchange ends without a context deadline
// when the server only ever answers as an ordinary STUN server.
func TestExchangePollTimeout(t *testing.T) {
	addr := startServer(t, STUNServerConfig{Secret: testSecret, Handler: HandlerFunc(upper)})
	client := newClient(t, addr, STUNClientConfig{
		Secret:      []byte("not the secret"),
		PollTimeout: 100 * time.Millisecond,
	})

	_, err := client.Exchange(context.Background(), []byte("x"))
	require.ErrorIs(t, err, ErrNoResponse)
}

// TestServeEndsItsHandlers checks that a handler still running when Serve is
// told to stop has its context cancelled, and that Serve waits for it.
func TestServeEndsItsHandlers(t *testing.T) {
	started := make(chan struct{})
	var finished atomic.Bool
	blocking := HandlerFunc(func(ctx context.Context, _ []byte) ([]byte, error) {
		close(started)
		<-ctx.Done()
		// Still running after the cancellation, which Serve must wait out.
		time.Sleep(50 * time.Millisecond)
		finished.Store(true)

		return nil, ctx.Err()
	})

	server, err := NewSTUNServer(STUNServerConfig{
		Secret:  testSecret,
		Handler: blocking,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	require.NoError(t, err)

	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer conn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- server.Serve(ctx, conn) }()

	client, err := newSealer(testSecret, roleClient)
	require.NoError(t, err)
	session, err := newSessionID()
	require.NoError(t, err)
	data, err := client.seal(frame{kind: kindData, seq: 0, total: 1, session: session, payload: []byte("x")})
	require.NoError(t, err)
	covertBinding(t, conn.LocalAddr().String(), data)

	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("handler did not start")
	}

	cancel()
	select {
	case err := <-served:
		require.NoError(t, err)
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return")
	}
	require.True(t, finished.Load(), "Serve returned before its handler did")
}
