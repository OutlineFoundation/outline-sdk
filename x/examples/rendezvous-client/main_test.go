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

package main

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"golang.getoutline.org/sdk/x/rendezvous"
)

func TestCandidatesSingleServer(t *testing.T) {
	got, err := candidates([]byte("secret"), []string{"example.com:3478"}, time.Hour, time.Now(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != "example.com:3478" {
		t.Errorf("candidates = %v, want [example.com:3478]", got)
	}
}

func TestCandidatesListCurrentFirstNoRepeats(t *testing.T) {
	secret := []byte("secret")
	list := []string{"a:1", "b:1", "c:1", "d:1", "e:1", "f:1", "g:1", "h:1"}
	now := time.Date(2026, 10, 14, 10, 30, 0, 0, time.UTC)
	got, err := candidates(secret, list, time.Hour, now, 1)
	if err != nil {
		t.Fatal(err)
	}
	current, _ := rendezvous.DeriveIndex(secret, len(list), time.Hour, now)
	if got[0] != list[current] {
		t.Errorf("first candidate = %v, want current period %v", got[0], list[current])
	}
	if len(got) > 3 {
		t.Errorf("got %d candidates for skew 1, want at most 3", len(got))
	}
	seen := map[string]bool{}
	for _, c := range got {
		if seen[c] {
			t.Errorf("candidate %q repeated", c)
		}
		seen[c] = true
	}
}

func TestParseServerList(t *testing.T) {
	got, err := parseServerList(" a:1, b:2 ,,[2001:db8::1]:3 ")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"a:1", "b:2", "[2001:db8::1]:3"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("entry %d = %q, want %q", i, got[i], want[i])
		}
	}
	for _, bad := range []string{"", " , ", "nohostport", "a:1,b"} {
		if _, err := parseServerList(bad); err == nil {
			t.Errorf("parseServerList(%q) = nil, want error", bad)
		}
	}
}

func TestFetchDescriptorEndToEnd(t *testing.T) {
	secret := []byte("secret")
	descriptor := []byte("ss://example")
	server, err := rendezvous.NewSTUNServer(rendezvous.STUNServerConfig{
		Secret: secret,
		Handler: rendezvous.HandlerFunc(func(ctx context.Context, request []byte) ([]byte, error) {
			if !bytes.Equal(request, []byte("hello")) {
				t.Errorf("request = %q, want hello", request)
			}
			return descriptor, nil
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		server.Serve(ctx, conn)
	}()
	defer func() { cancel(); <-done }()

	// An unreachable first candidate must be skipped, not fatal.
	cands := []string{"127.0.0.1:1", conn.LocalAddr().String()}
	got, err := fetchDescriptor(ctx, cands, secret, rendezvous.DefaultAttrType, []byte("hello"), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, descriptor) {
		t.Errorf("descriptor = %q, want %q", got, descriptor)
	}

	_, err = fetchDescriptor(ctx, []string{conn.LocalAddr().String()}, []byte("wrong"), rendezvous.DefaultAttrType, []byte("hello"), time.Second)
	if err == nil {
		t.Error("exchange with the wrong secret succeeded")
	}
}
