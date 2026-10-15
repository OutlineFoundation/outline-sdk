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

// Command rendezvous-client obtains a transport config from a rendezvous
// server over STUN, then fetches a URL through that transport.
//
// It is the counterpart of rendezvous-server, for testing the rendezvous from
// behind a real censor. Without a URL it prints the config it received.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/lmittmann/tint"
	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/x/configurl"
	"golang.getoutline.org/sdk/x/rendezvous"
	"golang.getoutline.org/sdk/x/stun"
	"golang.org/x/term"
)

func init() {
	flag.Usage = func() {
		fmt.Fprintf(
			flag.CommandLine.Output(),
			"Usage: %s -secret <secret> -servers <host:port[,host:port...]> [flags...] [url]\n",
			path.Base(os.Args[0]),
		)
		flag.PrintDefaults()
	}
}

// candidates returns the server addresses to try, in order: the current
// period's choice first, then the neighbouring periods, so a drifting clock
// still finds the server. A single server is simply always current.
func candidates(
	secret []byte,
	servers []string,
	period time.Duration,
	now time.Time,
	skew int,
) ([]string, error) {
	indexes, err := rendezvous.DeriveIndexes(secret, len(servers), period, now, skew)
	if err != nil {
		return nil, err
	}

	out := make([]string, 0, len(indexes))
	for _, i := range indexes {
		out = append(out, servers[i])
	}

	return out, nil
}

// parseServerList splits a comma-separated list and checks each entry is
// host:port. Order matters: it must match the list the operator uses.
func parseServerList(s string) ([]string, error) {
	var list []string
	for _, entry := range strings.Split(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(entry); err != nil {
			return nil, fmt.Errorf("server %q: %w", entry, err)
		}
		list = append(list, entry)
	}

	if len(list) == 0 {
		return nil, errors.New("empty server list")
	}

	return list, nil
}

// fetchDescriptor runs the exchange against each candidate until one answers,
// and returns the server's response.
func fetchDescriptor(
	ctx context.Context,
	cands []string,
	secret []byte,
	attrType stun.AttrType,
	request []byte,
	timeout time.Duration,
) ([]byte, error) {
	var errs []error
	for _, addr := range cands {
		client, err := rendezvous.NewSTUNClient(rendezvous.STUNClientConfig{
			Endpoint: &transport.UDPEndpoint{Address: addr},
			Secret:   secret,
			AttrType: attrType,
		})
		if err != nil {
			return nil, err
		}

		slog.Debug("Trying rendezvous server", "addr", addr)
		actx, cancel := context.WithTimeout(ctx, timeout)
		resp, err := client.Exchange(actx, request)
		cancel()
		if err == nil {
			slog.Info("Rendezvous complete", "server", addr, "bytes", len(resp))
			return resp, nil
		}

		slog.Warn("Rendezvous failed", "server", addr, "error", err)
		errs = append(errs, fmt.Errorf("%s: %w", addr, err))

		if ctx.Err() != nil {
			break
		}
	}

	return nil, errors.Join(errs...)
}

func main() {
	secretFlag := flag.String("secret", "", "Shared secret (required)")
	serversFlag := flag.String("servers", "", "Rendezvous server address, or a comma-separated host:port list to rotate through (order must match the operator's)")
	periodFlag := flag.Duration("period", rendezvous.DefaultPeriod, "Rotation period when -servers lists several")
	skewFlag := flag.Int("skew", 1, "How many neighbouring periods to try when -servers lists several")
	attrFlag := flag.String("attr", rendezvous.DefaultAttrType.String(), "STUN attribute type carrying the payload, must match the server")
	requestFlag := flag.String("request", "hello", "Payload to send in the exchange")
	timeoutFlag := flag.Duration("timeout", 10*time.Second, "Timeout for one rendezvous attempt and for the fetch")
	verboseFlag := flag.Bool("v", false, "Enable debug output")

	flag.Parse()

	logLevel := slog.LevelInfo
	if *verboseFlag {
		logLevel = slog.LevelDebug
	}

	slog.SetDefault(slog.New(tint.NewHandler(
		os.Stderr,
		&tint.Options{NoColor: !term.IsTerminal(int(os.Stderr.Fd())), Level: logLevel},
	)))

	if *secretFlag == "" || *serversFlag == "" {
		slog.Error("-secret and -servers are required")
		flag.Usage()
		os.Exit(1)
	}

	attrType, err := stun.ParseAttrType(*attrFlag)
	if err != nil {
		slog.Error("Invalid -attr", "error", err)
		os.Exit(1)
	}

	if !attrType.ComprehensionOptional() {
		slog.Error("Invalid -attr: must be comprehension-optional (>= 0x8000)", "attr", attrType)
		os.Exit(1)
	}

	servers, err := parseServerList(*serversFlag)
	if err != nil {
		slog.Error("Invalid -servers", "error", err)
		os.Exit(1)
	}

	secret := []byte(*secretFlag)
	cands, err := candidates(secret, servers, *periodFlag, time.Now(), *skewFlag)
	if err != nil {
		slog.Error("Cannot derive server addresses", "error", err)
		os.Exit(1)
	}

	ctx := context.Background()
	descriptor, err := fetchDescriptor(
		ctx,
		cands,
		secret,
		attrType,
		[]byte(*requestFlag),
		*timeoutFlag,
	)
	if err != nil {
		slog.Error("Rendezvous failed on every candidate", "error", err)
		os.Exit(1)
	}

	slog.Info("Received descriptor", "descriptor", string(descriptor))

	url := flag.Arg(0)
	if url == "" {
		fmt.Println(string(descriptor))
		return
	}

	dialer, err := configurl.NewDefaultProviders().NewStreamDialer(ctx, string(descriptor))
	if err != nil {
		slog.Error("Could not create dialer from descriptor", "error", err)
		os.Exit(1)
	}

	httpClient := &http.Client{
		Timeout: *timeoutFlag,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				if !strings.HasPrefix(network, "tcp") {
					return nil, fmt.Errorf("protocol not supported: %v", network)
				}
				return dialer.DialStream(ctx, addr)
			},
		},
	}

	defer httpClient.CloseIdleConnections()

	resp, err := httpClient.Get(url)
	if err != nil {
		slog.Error("HTTP request failed", "error", err)
		os.Exit(1)
	}
	defer resp.Body.Close()

	slog.Info("HTTP response", "status", resp.Status, "proto", resp.Proto)
	if _, err := io.Copy(os.Stdout, resp.Body); err != nil {
		slog.Error("Read of page body failed", "error", err)
		os.Exit(1)
	}

	fmt.Println()
}
