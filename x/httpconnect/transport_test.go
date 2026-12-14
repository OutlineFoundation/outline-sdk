// Copyright 2026 The Outline Authors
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

package httpconnect

// These tests check the net/http behavior that the transports in transport.go rely on,
// so that a change in a future Go release shows up as a test failure.

import (
	"context"
	stdTLS "crypto/tls"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/transport/tls"
	"golang.getoutline.org/sdk/x/httpproxy"
)

// testProxy is a CONNECT proxy that records the protocol of each request it serves and
// keeps the connections it accepts, so a test can drop them.
type testProxy struct {
	addr string

	mu     sync.Mutex
	protos []string
	conns  []net.Conn
}

// testProxyConfig configures [newTestProxy].
type testProxyConfig struct {
	// tls serves TLS with HTTP/1.1 and HTTP/2 offered over ALPN. Otherwise it serves h2c only.
	tls bool
	// maxStreams is the HTTP/2 SETTINGS_MAX_CONCURRENT_STREAMS the proxy advertises. Zero means the default.
	maxStreams int
}

// newTestProxy starts a CONNECT proxy and returns it with the [TransportOption]s a client
// needs to reach it.
func newTestProxy(t *testing.T, cfg testProxyConfig) (*testProxy, []TransportOption) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "Listen")

	p := &testProxy{addr: ln.Addr().String()}
	connect := httpproxy.NewConnectHandler(&transport.TCPDialer{})
	protocols := new(http.Protocols)
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			p.mu.Lock()
			p.protos = append(p.protos, r.Proto)
			p.mu.Unlock()
			connect.ServeHTTP(w, r)
		}),
		Protocols: protocols,
		HTTP2:     &http.HTTP2Config{MaxConcurrentStreams: cfg.maxStreams},
		ConnState: func(c net.Conn, s http.ConnState) {
			if s == http.StateNew {
				p.mu.Lock()
				p.conns = append(p.conns, c)
				p.mu.Unlock()
			}
		},
	}
	t.Cleanup(func() { srv.Close() })

	var opts []TransportOption
	if cfg.tls {
		protocols.SetHTTP1(true)
		protocols.SetHTTP2(true)
		cert, pool := tlsCertPool(t)
		srv.TLSConfig = &stdTLS.Config{Certificates: []stdTLS.Certificate{cert}}
		go func() { _ = srv.ServeTLS(ln, "", "") }()
		opts = append(opts, WithTLSOptions(tls.WithCertVerifier(&tls.StandardCertVerifier{Roots: pool})))
	} else {
		protocols.SetUnencryptedHTTP2(true)
		go func() { _ = srv.Serve(ln) }()
		opts = append(opts, WithPlainHTTP())
	}
	return p, opts
}

// requestProtos returns the protocol of each request the proxy has served.
func (p *testProxy) requestProtos() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.protos...)
}

// dropConns closes every connection the proxy has accepted so far, like a network failure
// would: TLS connections are closed without sending a close_notify alert.
func (p *testProxy) dropConns() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		if tc, ok := c.(*stdTLS.Conn); ok {
			c = tc.NetConn()
		}
		c.Close()
	}
	p.conns = nil
}

// countingDialer is a [transport.StreamDialer] that counts the connections it opens.
type countingDialer struct {
	dials atomic.Int32

	mu    sync.Mutex
	conns []*watchedConn
}

func (d *countingDialer) DialStream(ctx context.Context, addr string) (transport.StreamConn, error) {
	d.dials.Add(1)
	conn, err := (&transport.TCPDialer{}).DialStream(ctx, addr)
	if err != nil {
		return nil, err
	}
	wc := &watchedConn{StreamConn: conn, readFailed: make(chan struct{})}
	d.mu.Lock()
	d.conns = append(d.conns, wc)
	d.mu.Unlock()
	return wc, nil
}

// conn returns the i-th connection the dialer opened.
func (d *countingDialer) conn(i int) *watchedConn {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.conns[i]
}

// watchedConn is a [transport.StreamConn] that reports when a Read fails, which is how
// the HTTP client learns that the proxy closed the connection.
type watchedConn struct {
	transport.StreamConn
	once       sync.Once
	readFailed chan struct{}
}

func (c *watchedConn) Read(b []byte) (int, error) {
	n, err := c.StreamConn.Read(b)
	if err != nil {
		c.once.Do(func() { close(c.readFailed) })
	}
	return n, err
}

// newEchoServer starts a TCP server that echoes back what it reads, and returns its address.
func newEchoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "Listen")
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return ln.Addr().String()
}

// dialEcho opens a tunnel to the echo server at addr, checks that it echoes, and returns it open.
// It fails the test instead of blocking if the tunnel cannot be opened within a few seconds.
func dialEcho(t *testing.T, client transport.StreamDialer, addr string) net.Conn {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialStream(ctx, addr)
	require.NoError(t, err, "DialStream")
	t.Cleanup(func() { conn.Close() })

	require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err, "Write")
	got := make([]byte, 4)
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err, "ReadFull")
	require.Equal(t, "ping", string(got))
	require.NoError(t, conn.SetDeadline(time.Time{}))
	return conn
}

// TestHTTPProxyTransport_ALPN checks that NewHTTPProxyTransport offers exactly the ALPN
// protocols from the TLS options. When HTTP/2 is enabled, http.Transport adds "h2" and
// "http/1.1" to TLSClientConfig.NextProtos, so the handshake happens in DialTLSContext instead.
func TestHTTPProxyTransport_ALPN(t *testing.T) {
	for _, tc := range []struct {
		name      string
		alpn      []string
		wantProto string
	}{
		// Without ALPN the server cannot select h2, even though it supports it.
		{name: "none", alpn: nil, wantProto: "HTTP/1.1"},
		{name: "http1", alpn: []string{"http/1.1"}, wantProto: "HTTP/1.1"},
		{name: "h2", alpn: []string{"h2", "http/1.1"}, wantProto: "HTTP/2.0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			proxy, opts := newTestProxy(t, testProxyConfig{tls: true})
			if tc.alpn != nil {
				opts = append(opts, WithTLSOptions(tls.WithALPN(tc.alpn)))
			}
			rt, err := NewHTTPProxyTransport(&transport.TCPDialer{}, proxy.addr, opts...)
			require.NoError(t, err, "NewHTTPProxyTransport")
			client, err := NewConnectClient(rt)
			require.NoError(t, err, "NewConnectClient")

			verifyTunnel(t, client)
			require.Equal(t, []string{tc.wantProto}, proxy.requestProtos())
		})
	}
}

// TestH2ProxyTransport_NewConnections checks that MaxConnsPerHost: 1 on NewH2ProxyTransport
// does not stop it from opening a new connection when the current one cannot be used. Open
// HTTP/2 connections count toward MaxConnsPerHost, but net/http releases a connection's
// slot when it closes or cannot take another stream.
func TestH2ProxyTransport_NewConnections(t *testing.T) {
	for _, mode := range []struct {
		name string
		tls  bool
	}{{"h2c", false}, {"tls", true}} {
		t.Run(mode.name, func(t *testing.T) {
			t.Run("connection dropped", func(t *testing.T) {
				t.Parallel()
				proxy, opts := newTestProxy(t, testProxyConfig{tls: mode.tls})
				dialer := &countingDialer{}
				rt, err := NewH2ProxyTransport(dialer, proxy.addr, opts...)
				require.NoError(t, err, "NewH2ProxyTransport")
				client, err := NewConnectClient(rt)
				require.NoError(t, err, "NewConnectClient")
				echoAddr := newEchoServer(t)

				dialEcho(t, client, echoAddr)
				proxy.dropConns()
				// Wait for the HTTP client to see the connection close.
				select {
				case <-dialer.conn(0).readFailed:
				case <-time.After(5 * time.Second):
					t.Fatal("the client did not see the dropped connection")
				}

				dialEcho(t, client, echoAddr)
				require.Equal(t, int32(2), dialer.dials.Load(), "dials")
			})

			t.Run("stream limit", func(t *testing.T) {
				t.Parallel()
				const maxStreams = 2
				proxy, opts := newTestProxy(t, testProxyConfig{tls: mode.tls, maxStreams: maxStreams})
				dialer := &countingDialer{}
				rt, err := NewH2ProxyTransport(dialer, proxy.addr, opts...)
				require.NoError(t, err, "NewH2ProxyTransport")
				client, err := NewConnectClient(rt)
				require.NoError(t, err, "NewConnectClient")
				echoAddr := newEchoServer(t)

				// Tunnels are opened one at a time and kept open. Each connection takes
				// maxStreams tunnels, then the transport has to open another. Opening them
				// one at a time means the client always has the connection's SETTINGS
				// before it would exceed the limit.
				const tunnels = 5
				for range tunnels {
					dialEcho(t, client, echoAddr)
				}
				require.Equal(t, int32((tunnels+maxStreams-1)/maxStreams), dialer.dials.Load(), "dials")
			})
		})
	}
}
