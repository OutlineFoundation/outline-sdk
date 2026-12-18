// Copyright 2023 The Outline Authors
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

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"time"

	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/x/configurl"
	"golang.getoutline.org/sdk/x/httpproxy"
	"golang.getoutline.org/sdk/x/smart"
)

var debugLog log.Logger = *log.New(io.Discard, "", 0)

type stringArrayFlagValue []string

func (v *stringArrayFlagValue) String() string {
	return fmt.Sprint(*v)
}

func (v *stringArrayFlagValue) Set(value string) error {
	*v = append(*v, value)
	return nil
}

func selectTestURLs(testURLs, domains []string, stderr io.Writer) ([]string, error) {
	if len(domains) > 0 {
		fmt.Fprintln(stderr, "Warning: --domain is deprecated. Use --test-urls instead.")
		if len(testURLs) > 0 {
			return nil, errors.New("cannot specify both --test-urls and --domain")
		}
		return domains, nil
	}
	if len(testURLs) == 0 {
		return nil, errors.New("must specify --test-urls")
	}
	return testURLs, nil
}

func supportsHappyEyeballs(dialer transport.StreamDialer) bool {
	// Some proxy protocols, most notably Shadowsocks, can't communicate connection success.
	// Our shadowsocks.StreamDialer will return a connection successfully as long as it can
	// connect to the proxy server, regardless of whether it can connect to the target.
	// This breaks HappyEyeballs.
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*2)
	conn, err := dialer.DialStream(ctx, "invalid:0")
	cancel()
	if conn != nil {
		conn.Close()
	}
	// If the dialer returns success on an invalid address, it doesn't support Happy Eyeballs.
	return err != nil
}

func main() {
	verboseFlag := flag.Bool("v", false, "Enable debug output")
	addrFlag := flag.String("localAddr", "localhost:1080", "Local proxy address")
	configFlag := flag.String("config", "config.yaml", "Address of the config file")
	transportFlag := flag.String("transport", "", "The base transport for the connections")
	var testURLsFlag, domainsFlag stringArrayFlagValue
	flag.Var(&testURLsFlag, "test-urls", "HTTPS URL or bare domain to test. Repeat for multiple URLs.")
	flag.Var(&domainsFlag, "domain", "Deprecated. Use --test-urls instead.")
	cacheFlag := flag.String("cacheFile", "", "The file used to cache strategies")

	flag.Parse()
	if *verboseFlag {
		debugLog = *log.New(os.Stderr, "", log.LstdFlags|log.Lmicroseconds|log.Lshortfile)
	}

	testURLs, err := selectTestURLs(testURLsFlag, domainsFlag, os.Stderr)
	if err != nil {
		log.Fatal(err)
	}

	if *configFlag == "" {
		log.Fatal("Must specify flag --config")
	}

	strategyConfig, err := os.ReadFile(*configFlag)
	if err != nil {
		log.Fatalf("Could not read config: %v", err)
	}

	registry := configurl.NewDefaultRegistry()
	packetDialer, err := configurl.New[transport.PacketDialer](context.Background(), registry, *transportFlag)
	if err != nil {
		log.Fatalf("Could not create packet dialer: %v", err)
	}
	streamDialer, err := configurl.New[transport.StreamDialer](context.Background(), registry, *transportFlag)
	if err != nil {
		log.Fatalf("Could not create stream dialer: %v", err)
	}
	if !supportsHappyEyeballs(streamDialer) {
		fmt.Println("⚠️ Warning: base transport is not compatible with Happy Eyeballs. Disabling IPv6.")
		innerDialer := streamDialer
		// Disable IPv6 if the dialer doesn't support HappyEyballs.
		streamDialer = transport.FuncStreamDialer(func(ctx context.Context, addr string) (transport.StreamConn, error) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
				return nil, fmt.Errorf("IPv6 not supported")
			}
			return innerDialer.DialStream(ctx, addr)
		})
	}

	parseStreamDialer := func(context.Context, configurl.Registry, *configurl.Config) (transport.StreamDialer, error) {
		return streamDialer, nil
	}
	configurl.RegisterBase(registry, parseStreamDialer)
	parsePacketDialer := func(context.Context, configurl.Registry, *configurl.Config) (transport.PacketDialer, error) {
		return packetDialer, nil
	}
	configurl.RegisterBase(registry, parsePacketDialer)
	finderConfig := smart.NewFinderConfig().
		SetConfigURLRegistry(registry).
		SetLogWriter(debugLog.Writer()).
		SetTestTimeout(5 * time.Second)
	if len(*cacheFlag) > 0 {
		if cache, err := NewJSONFileCache(*cacheFlag); err == nil {
			finderConfig.SetCache(cache)
		}
	}
	finder, err := finderConfig.New()
	if err != nil {
		log.Fatalf("Could not create strategy finder: %v", err)
	}

	fmt.Println("Finding strategy")
	startTime := time.Now()
	findCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	dialer, err := finder.NewDialer(findCtx, testURLs, strategyConfig)
	if err != nil {
		log.Fatalf("Failed to find dialer: %v", err)
	}
	fmt.Printf("Found strategy in %0.2fs\n", time.Since(startTime).Seconds())
	logDialer := transport.FuncStreamDialer(func(ctx context.Context, address string) (transport.StreamConn, error) {
		conn, err := dialer.DialStream(ctx, address)
		if err != nil {
			debugLog.Printf("Failed to dial %v: %v\n", address, err)
		}
		return conn, err
	})

	listener, err := net.Listen("tcp", *addrFlag)
	if err != nil {
		log.Fatalf("Could not listen on address %v: %v", *addrFlag, err)
	}
	defer listener.Close()
	fmt.Printf("Proxy listening on %v\n", listener.Addr().String())

	server := http.Server{
		Handler:  httpproxy.NewProxyHandler(logDialer),
		ErrorLog: &debugLog,
	}
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Error running web server: %v", err)
		}
	}()

	// Wait for interrupt signal to stop the proxy.
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt)
	<-sig
	fmt.Println("Shutting down")
	// Gracefully shut down the server, with a 5s timeout.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Shutdown(ctx); err != nil {
		log.Fatalf("Failed to shutdown gracefully: %v", err)
	}
}
