# Smart Dialer

The **Smart Dialer** searches for a strategy that unblocks DNS and TLS for a list of HTTPS URLs and bare domains. It takes a config describing multiple strategies to pick from.

## YAML config for the Smart Dialer

The config that the Smart Dialer takes is in a YAML format. Here is an example:

```yaml
dns:
  - system: {}
  - https:
      name: 8.8.8.8
  - https:
      name: 9.9.9.9
tls:
  - ""
  - split:2
  - tlsfrag:1

fallback:
  - ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTprSzdEdHQ0MkJLOE9hRjBKYjdpWGFK@1.2.3.4:9999/?outline=1
```

### DNS Configuration

*   The `dns` field specifies a list of DNS resolvers to test.
*   Each DNS resolver can be one of the following types:
    *   `system`: Use the system resolver. Specify with an empty object.
    *   `https`: Use an encrypted DNS over HTTPS (DoH) resolver.
    *   `tls`: Use an encrypted DNS over TLS (DoT) resolver.
    *   `udp`: Use a UDP resolver.
    *   `tcp`: Use a TCP resolver.

#### DNS-over-HTTPS Resolver (DoH)

```yaml
https:
  name: dns.google
  address: 8.8.8.8
```

*   `name`: The domain name of the DoH server.
*   `address`: The host:port of the DoH server. Defaults to `name`:443.

#### DNS-over-TLS Resolver (DoT)

```yaml
tls:
  name: dns.google
  address: 8.8.8.8
```

*   `name`: The domain name of the DoT server.
*   `address`: The host:port of the DoT server. Defaults to `name`:853.

#### UDP Resolver

```yaml
udp:
  address: 8.8.8.8
```

*   `address`: The host:port of the UDP resolver.

#### TCP Resolver

```yaml
tcp:
  address: 8.8.8.8
```

*   `address`: The host:port of the TCP resolver.

### TLS Configuration

*   The `tls` field specifies a list of TLS transports to test.
*   Each TLS transport is a string that specifies the transport to use.
*   For example, `override:host=cloudflare.net|tlsfrag:1` specifies a transport that uses domain fronting with Cloudflare and TLS fragmentation. See the [config documentation](https://pkg.go.dev/golang.getoutline.org/sdk/x/configurl#hdr-Configuration_Format) for details.

### Fallback Configuration

A fallback configuration is used if none of the proxyless strategies are able to connect. For example it can specify a backup proxy server to attempt the user's connection. Using a fallback will be slower to start, since first the other DNS/TLS strategies must fail/timeout.

The fallback strings should be:

*   A valid StreamDialer config string as defined in [configurl](https://pkg.go.dev/golang.getoutline.org/sdk/x/configurl#hdr-Proxy_Protocols)
*   A valid Psiphon configuration object as a child of a `psiphon` field.

#### Shadowsocks server example

```yaml
fallback:
  - ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTprSzdEdHQ0MkJLOE9hRjBKYjdpWGFK@1.2.3.4:9999/?outline=1
```

#### SOCKS5 server example

```yaml
fallback:
  - socks5://[USERINFO]@[HOST]:[PORT]
```

#### Psiphon config example

> [!WARNING]
> The Psiphon library is not included in the build by default because the Psiphon codebase uses GPL. To support Psiphon configuration please build using the [`psiphon` build tag](https://pkg.go.dev/golang.getoutline.org/sdk/x/psiphon).
> When integrating Psiphon into your application please work with the Psiphon team at sponsor@psiphon.ca

JSON is a subset of YAML. If you have an existing psiphon JSON configuration file you can simply copy-and-paste it into your smart-proxy config.yaml file like so:

```yaml
fallback:
  - psiphon: <YOUR_PSIPHON_CONFIG_HERE>
```

```yaml
fallback:
  - psiphon: {
      "PropagationChannelId": "FFFFFFFFFFFFFFFF",
      "SponsorId": "FFFFFFFFFFFFFFFF",
      "DisableLocalSocksProxy" : true,
      "DisableLocalHTTPProxy" : true,
      ...
    }
```

### Using the Smart Dialer

Create a `Finder` with `NewFinderConfig().New()` and pass the test URLs and YAML config
to `NewDialer`. It returns a `transport.StreamDialer` that uses the selected strategy.

DNS tests use just the hostnames. Each TLS or fallback candidate must pass all
test URLs, including when resuming a cached strategy. With no `tls` entries,
bare domains only test DNS. Explicit URLs still test the connection using
the selected resolver before the dialer can skip fallback.

- A bare domain keeps the original `HEAD /` check on HTTPS port 443. Any HTTP status passes.
- An HTTPS URL tests a `GET` with the given path and query. Use a DNS name on port 443, without credentials or a fragment. The response must be 2xx or 3xx. The test reads the original response body without following redirects.

The GET test requests identity encoding and reads the entire body.
A read error or timeout fails the test. Choose a resource small enough to
download within the timeout on each strategy you test.

[Cloudflare reported](https://blog.cloudflare.com/russian-internet-users-are-unable-to-access-the-open-internet/)
that some ISPs in Russia let users download only the first 16 KB of a web asset.
To detect this kind of throttling, choose a URL that serves more than 16 KB
directly, without a redirect.

In the [smart-proxy example](../examples/smart-proxy/), repeat `--test-urls`
once per URL or bare domain. The deprecated `--domain` flag still works on its
own. Using both flags is an error.

`Finder` is an interface with a private implementation. Configure the registry,
fallback parsers, and other settings before calling `New()`. The deprecated
`StrategyFinder` struct delegates to the same implementation for existing callers.

For example:

```go
finder, err := smart.NewFinderConfig().
	SetTestTimeout(5 * time.Second).
	SetLogWriter(os.Stdout).
	New()
if err != nil {
	// Handle an invalid config.
	return
}

configBytes := []byte(`
dns:
  - system: {}
  - https:
      name: 8.8.8.8
  - https:
      name: 9.9.9.9
tls:
  - ""
  - split:2
  - tlsfrag:1
fallback:
  - ss://Y2hhY2hhMjAtaWV0Zi1wb2x5MTMwNTprSzdEdHQ0MkJLOE9hRjBKYjdpWGFK@1.2.3.4:9999/?outline=1
`)

testURLs := []string{"https://news.example.org/assets/probe.bin?v=1", "api.example.org"}
dialer, err := finder.NewDialer(context.Background(), testURLs, configBytes)
if err != nil {
    // Handle error.
}

// Use dialer to create connections.
```

Please note that this is a basic example and may need to be adapted for your specific use case.

## Extending config URLs

Pass a `configurl.Registry` to `FinderConfig.SetConfigURLRegistry`.
For Mobileproxy, use `SmartDialerOptions.ConfigURLRegistry()` to register components
on the options' registry, or `SetConfigURLRegistry` to supply your own. Component
libraries can expose `RegisterCustomComponent(opts *mobileproxy.SmartDialerOptions,
name string)` from a Go wrapper package for mobile bindings.

Use `configurl.Register` for named parsers and `RegisterBase` for a default base
parser. To reuse an existing dialer, register a parser that returns it.
Component parsers receive `(ctx, registry, config)`. Use that registry when calling
`configurl.NewFromConfig[transport.StreamDialer](ctx, registry, config.BaseConfig)` to
construct its dependency. Fallback parsers
can capture the same registry and call `configurl.New[transport.StreamDialer]`
for nested config URLs.

Complete registrations before the first `New` or `NewStreamDialer` call. Each TLS
search wraps the registry to override the default stream base. Each TLS attempt
receives the same selected DNS dialer and cache, including when a component parses
a separate nested config. The shared registry is never modified by the finder.
DNS discovery and fallbacks use the original base; packet bases are unchanged.
Config URLs need no extra component or prefix. A component must forward its
construction context and registry to dependencies and use each later operation's context
when dialing.

## Adding a new fallback strategy

Fallback strategies are used when none of the proxyless strategies are successful. They are typically proxies that are expected to be more reliable.

To add a new fallback strategy:

1. Create a `FallbackParser` function. This function takes a `YAMLNode` and returns a `transport.StreamDialer` and a config signature.
2. Register the `FallbackParser` with the `mobileproxy.SmartDialerOptions.RegisterFallbackParser` method.

For example, this is how you can register a fallback that is configured with `{error: "my error message"}` that
always returns an error on dial:

```go
func RegisterErrorConfig(opt *mobileproxy.SmartDialerOptions, name string) {
	opt.RegisterFallbackParser(name, func(ctx context.Context, yamlNode smart.YAMLNode) (transport.StreamDialer, string, error) {
		switch typed := yamlNode.(type) {
		case string:
			dialer := transport.FuncStreamDialer(func(ctx context.Context, addr string) (transport.StreamConn, error) {
				return nil, errors.New(typed)
			})
			return dialer, typed, nil
		default:
			return nil, "", fmt.Errorf("invalid error dialer config")
		}
	})
}

func main() {
	// ...
	opts := mobileproxy.NewSmartDialerOptions(mobileproxy.NewListFromLines(*testURLsFlag), *configFlag)
	opts.SetLogWriter(mobileproxy.NewStderrLogWriter())
	RegisterErrorConfig(opts, "error")
  //...
}
```
