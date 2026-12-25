// Copyright 2025 The Outline Authors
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

package mobileproxy

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"golang.getoutline.org/sdk/transport"
	"golang.getoutline.org/sdk/x/configurl"
	"golang.getoutline.org/sdk/x/smart"
)

// StreamDialer encapsulates the logic to create stream connections (like TCP).
type StreamDialer struct {
	transport.StreamDialer
}

var configRegistry = configurl.NewDefaultRegistry()

// NewStreamDialerFromConfig creates a [StreamDialer] based on the given config.
// The config format is specified in https://pkg.go.dev/golang.getoutline.org/sdk/x/configurl#hdr-Config_Format.
func NewStreamDialerFromConfig(transportConfig string) (*StreamDialer, error) {
	dialer, err := configurl.New[transport.StreamDialer](context.Background(), configRegistry, transportConfig)
	if err != nil {
		return nil, err
	}
	return &StreamDialer{dialer}, nil
}

// SmartDialerOptions specifies the options for creating a "Smart Dialer".
// A "Smart Dialer" automatically selects the best DNS/TLS strategy to connect to the internet.
// Create options with NewSmartDialerOptions and finish configuring them before use.
// The zero value has no test URLs or config, but its setters are safe to call.
type SmartDialerOptions struct {
	testURLs        []string
	config          []byte
	registry        configurl.MutableRegistry
	logWriter       io.Writer
	cache           smart.StrategyResultCache
	fallbackParsers map[string]smart.FallbackParser
}

// NewSmartDialerOptions initializes the required options for creating a "Smart Dialer".
//
// testURLs lists the targets used to check connectivity for each strategy.
// It can mix HTTPS URLs and bare domains. Use a direct HTTPS URL
// on port 443 to GET a resource and read its entire body.
// The response must be 2xx or 3xx. Redirects are not followed. A bare domain keeps
// the lightweight HEAD / check.
// DNS tests use only the hostname.
//
// config defines the strategies to test in YAML. For an example, see
// https://github.com/OutlineFoundation/outline-sdk/blob/main/x/examples/smart-proxy/config.yaml
func NewSmartDialerOptions(testURLs *StringList, config string) *SmartDialerOptions {
	return &SmartDialerOptions{
		testURLs: testURLs.list,
		config:   []byte(config),
		registry: configurl.NewDefaultRegistry(),
	}
}

// ConfigURLRegistry returns the shared registry used for TLS and fallback config
// URLs. Go component libraries can register types or capture this registry in a
// fallback parser to parse nested config URLs. Component parsers receive the
// registry to use for their dependencies, including any TLS search overrides.
// Finish registrations before calling NewStreamDialer; do not change the registry
// while dialers are being built or used. Use configurl.RegisterBase to configure
// the default bases before first use; its parser can return an existing dialer.
//
// This is a Go API. For mobile bindings, expose a Go helper such as
// RegisterCustomComponent(opts *SmartDialerOptions, name string) from a bound
// wrapper package and perform the registration there.
func (opt *SmartDialerOptions) ConfigURLRegistry() configurl.MutableRegistry {
	if opt.registry == nil {
		opt.registry = configurl.NewDefaultRegistry()
	}
	return opt.registry
}

// SetConfigURLRegistry replaces the registry used for config URLs and DNS bases.
// A nil registry selects a fresh default registry. This is a Go-only setup API;
// call it before registering fallback parsers that capture ConfigURLRegistry.
func (opt *SmartDialerOptions) SetConfigURLRegistry(registry configurl.MutableRegistry) *SmartDialerOptions {
	if registry == nil {
		registry = configurl.NewDefaultRegistry()
	}
	opt.registry = registry
	return opt
}

// SetLogWriter configures an optional LogWriter for logging the strategy selection process.
func (opt *SmartDialerOptions) SetLogWriter(logw LogWriter) {
	opt.logWriter = toWriter(logw)
}

// SetStrategyCache configures an optional StrategyCache to store successful strategies,
// speeding up NewDialer calls.
func (opt *SmartDialerOptions) SetStrategyCache(cache StrategyCache) {
	if cache == nil {
		opt.cache = nil
	} else {
		opt.cache = &strategyCacheAdapter{cache}
	}
}

// RegisterFallbackParser registers a YAML fallback type before searches begin.
// The parser can capture ConfigURLRegistry to construct nested config URLs.
func (opt *SmartDialerOptions) RegisterFallbackParser(name string, parser smart.FallbackParser) {
	if opt.fallbackParsers == nil {
		opt.fallbackParsers = make(map[string]smart.FallbackParser)
	}
	opt.fallbackParsers[name] = parser
}

// NewStreamDialer creates a new "Smart" StreamDialer using the configured options.
// It finds the best-performing DNS/TLS strategy and returns a StreamDialer that uses this strategy.
func (opt *SmartDialerOptions) NewStreamDialer() (*StreamDialer, error) {
	// A nil registry selects a fresh default registry without modifying opt, so
	// concurrent calls on zero-value options remain read-only.
	finderConfig := smart.NewFinderConfig().SetConfigURLRegistry(opt.registry).
		SetLogWriter(opt.logWriter).SetCache(opt.cache)
	for name, parser := range opt.fallbackParsers {
		finderConfig.RegisterFallbackParser(name, parser)
	}
	finder, err := finderConfig.New()
	if err != nil {
		return nil, fmt.Errorf("invalid smart dialer options: %w", err)
	}

	dialer, err := finder.NewDialer(context.Background(), opt.testURLs, opt.config)
	if err != nil {
		return nil, fmt.Errorf("failed to find dialer: %w", err)
	}
	return &StreamDialer{dialer}, nil
}

// NewSmartStreamDialer automatically selects a DNS and TLS strategy to use, and returns a [StreamDialer]
// that will use the selected strategy.
// It uses testURLs to find a strategy that can reach all the specified HTTPS URLs
// and bare domains. See [NewSmartDialerOptions] for how each entry is tested.
// The strategies to search are given in the searchConfig. An example can be found in
// https://golang.getoutline.org/sdk/x/examples/smart-proxy/config.yaml
//
// Deprecated: Use [SmartDialerOptions] NewStreamDialer instead.
func NewSmartStreamDialer(testURLs *StringList, searchConfig string, logWriter LogWriter) (*StreamDialer, error) {
	opt := NewSmartDialerOptions(testURLs, searchConfig)
	opt.SetLogWriter(logWriter)
	return opt.NewStreamDialer()
}

// StringList allows us to pass a list of strings to the Go Mobile functions, since Go Mobile doesn't
// support slices as parameters.
type StringList struct {
	list []string
}

// Append adds the string value to the end of the list.
func (l *StringList) Append(value string) {
	l.list = append(l.list, value)
}

// NewListFromLines creates a StringList by splitting the input string on new lines.
func NewListFromLines(lines string) *StringList {
	return &StringList{list: strings.Split(lines, "\n")}
}

// LogWriter is used as a sink for logging.
type LogWriter io.StringWriter

// NewStderrLogWriter creates a [LogWriter] that writes to the standard error output.
func NewStderrLogWriter() LogWriter {
	return &stringToBytesWriter{os.Stderr}
}

// Adaptor to convert an [io.StringWriter] to a [io.Writer].
type stringToBytesWriter struct {
	w io.Writer
}

// WriteString implements [io.StringWriter].
func (w *stringToBytesWriter) WriteString(logText string) (int, error) {
	return io.WriteString(w.w, logText)
}

// Adaptor to convert an [io.Writer] to a [io.StringWriter].
type bytestoStringWriter struct {
	sw io.StringWriter
}

// Write implements [io.Writer].
func (w *bytestoStringWriter) Write(b []byte) (int, error) {
	return w.sw.WriteString(string(b))
}

func toWriter(logWriter LogWriter) io.Writer {
	if logWriter == nil {
		return nil
	}
	if w, ok := logWriter.(io.Writer); ok {
		return w
	}
	return &bytestoStringWriter{logWriter}
}

// StrategyCache enables storing and retrieving successful strategies.
// Clients are required to provide a platform-specific implementation of this interface.
type StrategyCache interface {
	// Get retrieves the string value associated with the given key.
	// It should return an empty (or `null`) string if the key is not found.
	Get(key string) string

	// Put adds the string value with the given key to the cache.
	// If called with empty (or `null`) value, it should remove the cache entry.
	Put(key string, value string)
}

// strategyCacheAdapter adapts a [StrategyCache] to the [smart.StrategyResultCache].
// This is required because [smart.StrategyResultCache]'s Get returns multiple values,
// which is not supported by gomobile.
// This adapter also converts between []byte and string.
type strategyCacheAdapter struct {
	impl StrategyCache
}

func (sc *strategyCacheAdapter) Get(key string) (value []byte, ok bool) {
	v := sc.impl.Get(key)
	if v == "" {
		return nil, false
	}
	return []byte(v), true
}

func (sc *strategyCacheAdapter) Put(key string, value []byte) {
	sc.impl.Put(key, string(value))
}
