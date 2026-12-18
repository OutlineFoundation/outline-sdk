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

package smart

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/x/configurl"
)

func TestParseTestURL(t *testing.T) {
	for _, tc := range []struct {
		input, wantURL, wantMethod string
	}{
		{"example.org", "https://example.org./", http.MethodHead},
		{"example.org.", "https://example.org./", http.MethodHead},
		{"https://example.org/", "https://example.org/", http.MethodGet},
		{"https://example.org:443/a%2Fb?x=1", "https://example.org:443/a%2Fb?x=1", http.MethodGet},
	} {
		t.Run(tc.input, func(t *testing.T) {
			u, err := parseTestURL(tc.input)
			require.NoError(t, err)
			require.Equal(t, tc.wantURL, u.String())
			require.Equal(t, tc.wantMethod, u.method)
			require.Equal(t, "example.org.", u.domain())
		})
	}
}

func TestDialerURLUsesPort443(t *testing.T) {
	f := &finder{testTimeout: time.Second}
	for _, input := range []string{"example.org", "https://example.org/file", "https://example.org:443/file"} {
		t.Run(input, func(t *testing.T) {
			u, err := parseTestURL(input)
			require.NoError(t, err)
			// namedDialer reports the address passed to DialStream without dialing.
			err = f.testDialerURL(t.Context(), namedDialer("probe"), u, "")
			require.EqualError(t, err, "probe@example.org.:443")
		})
	}
}

func TestInvalidTestURLs(t *testing.T) {
	for _, input := range []string{
		"", "example.org/path", "http://example.org", "https:///path",
		"https://example.org:8443/", "https://127.0.0.1/", "https://[::1]/",
		"https://user:secret@example.org/", "https://example.org/%zz?secret",
		"https://example.org/path#section",
	} {
		t.Run(input, func(t *testing.T) {
			cache := &memoryStrategyCache{}
			f, err := NewFinderConfig().SetCache(cache).New()
			require.NoError(t, err)
			_, err = f.NewDialer(t.Context(), []string{"example.org", input}, []byte(`fallback: [""]`))
			require.ErrorContains(t, err, "invalid test URL at index 1")
			require.NotContains(t, err.Error(), "secret")
			require.Zero(t, cache.gets.Load(), "validate before resuming a cached strategy")
		})
	}
}

func TestURLWithDNSOnlyConfig(t *testing.T) {
	registry := configurl.NewDefaultRegistry()
	configurl.RegisterBase(registry, func(context.Context, configurl.Registry, *configurl.Config) (transport.PacketDialer, error) {
		return &countingDNSDialer{}, nil
	})
	configurl.RegisterBase(registry, func(context.Context, configurl.Registry, *configurl.Config) (transport.StreamDialer, error) {
		return namedDialer("direct"), nil
	})
	var logs bytes.Buffer
	f, err := NewFinderConfig().SetConfigURLRegistry(registry).SetLogWriter(&logs).New()
	require.NoError(t, err)
	config := []byte(`dns: [{udp: {address: resolver.invalid}}]`)
	_, err = f.NewDialer(t.Context(), []string{"example.org"}, config)
	require.NoError(t, err, "bare domains only require DNS in this configuration")
	logs.Reset()
	_, err = f.NewDialer(t.Context(), []string{"https://example.org/file?size=32768"}, config)
	require.ErrorContains(t, err, "direct@192.0.2.42:443")
	require.Contains(t, logs.String(), "(domain: example.org.)")
	require.NotContains(t, logs.String(), "/file")
}

func TestURLHTTP(t *testing.T) {
	const resource = "https://example.com:443/a%2Fb?x=1&x=2"
	for _, tc := range []struct {
		name    string
		input   string
		status  int
		length  int
		sent    int
		stall   bool
		wantErr string
	}{
		{"bare domain accepts redirect", "example.com", 301, 0, 0, false, ""},
		{"complete", resource, 200, 32 << 10, 32 << 10, false, ""},
		{"small but complete", resource, 200, 20, 20, false, ""},
		{"truncated", resource, 200, 32 << 10, 16 << 10, false, "unexpected EOF"},
		{"stalled", resource, 200, 32 << 10, 16 << 10, true, "context deadline exceeded"},
		{"stop at cap", resource, 200, 64 << 10, 32 << 10, true, ""},
		{"redirect without following", resource, 302, 0, 0, false, ""},
		{"truncated redirect body", resource, 302, 32 << 10, 16 << 10, false, "unexpected EOF"},
		{"not modified", resource, 304, 0, 0, false, ""},
		{"last 3xx status", resource, 399, 0, 0, false, ""},
		{"client error", resource, 400, 0, 0, false, "status 400"},
		{"server error", resource, 500, 0, 0, false, "status 500"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			u, err := parseTestURL(tc.input)
			require.NoError(t, err)
			require.Equal(t, "example.com.", u.domain())

			requests := make(chan *http.Request, 1)
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/redirected" {
					t.Error("probe followed a redirect")
					return
				}
				requests <- r
				if tc.input == resource {
					w.WriteHeader(http.StatusEarlyHints)
				}
				if tc.status == http.StatusFound {
					w.Header().Set("Location", "/redirected")
				}
				w.Header().Set("Content-Length", strconv.Itoa(tc.length))
				w.WriteHeader(tc.status)
				if tc.sent > 0 {
					w.Write(make([]byte, tc.sent))
				}
				if tc.stall {
					w.(http.Flusher).Flush()
					<-r.Context().Done()
				}
			}))
			defer server.Close()
			cfg := server.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
			cfg.ServerName = u.Hostname()
			conn, err := tls.Dial("tcp", server.Listener.Addr().String(), cfg)
			require.NoError(t, err)
			defer conn.Close()
			// Limit the test even if cancellation or the body cap regresses.
			require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
			timeout := 2 * time.Second
			if tc.stall && tc.wantErr != "" {
				timeout = 250 * time.Millisecond
			}
			ctx, cancel := context.WithTimeout(t.Context(), timeout)
			defer cancel()
			err = u.testHTTP(ctx, conn)
			if tc.wantErr == "" {
				require.NoError(t, err)
				require.NoError(t, ctx.Err(), "must not drain the body after reaching the cap")
			} else {
				require.ErrorContains(t, err, tc.wantErr)
			}
			require.NotEmpty(t, requests)
			r := <-requests
			if tc.input == resource {
				require.Equal(t, http.MethodGet, r.Method)
				require.Equal(t, "example.com:443", r.Host)
				require.Equal(t, "/a%2Fb?x=1&x=2", r.RequestURI)
				require.Equal(t, "identity", r.Header.Get("Accept-Encoding"))
			} else {
				require.Equal(t, http.MethodHead, r.Method)
				require.Equal(t, "example.com.", r.Host)
				require.Equal(t, "/", r.RequestURI)
			}
		})
	}
}
