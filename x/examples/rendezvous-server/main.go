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

// Command rendezvous-server runs a STUN server that hands a transport config
// to clients holding a shared secret, and answers everyone else as a plain
// STUN server.
//
// It exists to test the rendezvous from behind a real censor: does the server
// stay reachable, and does the covert exchange complete. The data path reuses
// whatever transport the returned config names, so the test isolates the
// rendezvous itself.
package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path"
	"syscall"

	"github.com/lmittmann/tint"
	"golang.getoutline.org/sdk/x/rendezvous"
	"golang.getoutline.org/sdk/x/stun"
	"golang.org/x/term"
)

func init() {
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "Usage: %s -secret <secret> -descriptor <transport config> [flags...]\n", path.Base(os.Args[0]))
		flag.PrintDefaults()
	}
}

func main() {
	secretFlag := flag.String("secret", "", "Shared secret clients must hold (required)")
	descriptorFlag := flag.String("descriptor", "", "Transport config returned to clients (required)")
	listenFlag := flag.String("listen", ":3478", "Address to listen on")
	attrFlag := flag.String("attr", rendezvous.DefaultAttrType.String(), "STUN attribute type carrying the payload")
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

	if *secretFlag == "" || *descriptorFlag == "" {
		slog.Error("-secret and -descriptor are required")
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

	descriptor := []byte(*descriptorFlag)
	server, err := rendezvous.NewSTUNServer(rendezvous.STUNServerConfig{
		Secret:   []byte(*secretFlag),
		AttrType: attrType,
		Handler: rendezvous.HandlerFunc(func(ctx context.Context, request []byte) ([]byte, error) {
			slog.Info("Rendezvous request", "bytes", len(request))
			slog.Debug("Rendezvous request body", "request", string(request))
			return descriptor, nil
		}),
	})
	if err != nil {
		slog.Error("Could not create server", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	conn, err := net.ListenPacket("udp", *listenFlag)
	if err != nil {
		slog.Error("Could not listen", "error", err)
		os.Exit(1)
	}
	defer conn.Close()

	slog.Info("Listening", "addr", conn.LocalAddr())
	if err := server.Serve(ctx, conn); err != nil {
		slog.Error("Server failed", "error", err)
		os.Exit(1)
	}

	slog.Info("Stopped")
}
