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
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// A testURL retains the HTTP method so a bare domain and an explicit
// homepage URL can use different probes.
type testURL struct {
	*url.URL
	method string
}

func parseTestURL(input string) (testURL, error) {
	method := http.MethodGet
	if !strings.ContainsAny(input, ":/?#@") {
		// Preserve the original HEAD request, including its fully qualified Host.
		method = http.MethodHead
		input = "https://" + makeFullyQualified(input) + "/"
	}
	u, err := url.Parse(input)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Fragment != "" {
		// Parse errors can include the full URL, including sensitive query parameters.
		return testURL{}, errors.New("expected a domain or an HTTPS URL without credentials or fragment")
	}
	host := u.Hostname()
	_, ipErr := netip.ParseAddr(strings.TrimSuffix(host, "."))
	if host == "" || host == "." || ipErr == nil {
		return testURL{}, errors.New("expected a DNS name")
	}
	if port := u.Port(); port != "" && port != "443" {
		return testURL{}, errors.New("only HTTPS port 443 is supported")
	}
	return testURL{URL: u, method: method}, nil
}

// Use a fully qualified name for DNS and dialing without changing the URL.
func (u testURL) domain() string {
	return makeFullyQualified(u.Hostname())
}

// Read past the observed 16 KiB cutoff without downloading a large resource
// in full for every strategy.
const maxTestBodyBytes = 32 << 10

func (u testURL) testHTTP(ctx context.Context, conn *tls.Conn) error {
	// Request.Write and ReadResponse don't observe the request context.
	stop := context.AfterFunc(ctx, func() { conn.NetConn().Close() })
	defer stop()

	req := &http.Request{Method: u.method, URL: u.URL}
	if u.method == http.MethodGet {
		req.Header = http.Header{"Accept-Encoding": {"identity"}}
	}
	if err := req.Write(conn); err != nil {
		return fmt.Errorf("writing HTTP request: %w", err)
	}
	reader := bufio.NewReader(conn)
	resp, err := http.ReadResponse(reader, req)
	// A server can send informational responses such as 103 Early Hints
	// before the response containing the resource.
	for err == nil && resp.StatusCode < 200 && resp.StatusCode != http.StatusSwitchingProtocols {
		resp.Body.Close()
		resp, err = http.ReadResponse(reader, req)
	}
	if err != nil {
		return fmt.Errorf("reading HTTP response: %w", err)
	}
	defer resp.Body.Close()
	// Close the connection first so Body.Close can't drain an unbounded response.
	defer conn.Close()

	if u.method == http.MethodHead {
		// Many bare domains redirect. Any response shows the domain is reachable.
		return nil
	}
	// Test the original response body even when the server redirects.
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusBadRequest {
		return fmt.Errorf("unexpected HTTP status %d", resp.StatusCode)
	}
	_, err = io.Copy(io.Discard, io.LimitReader(resp.Body, maxTestBodyBytes))
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return fmt.Errorf("reading HTTP response body: %w", err)
	}
	return nil
}
