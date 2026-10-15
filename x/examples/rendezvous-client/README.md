# Rendezvous client

Obtains a transport config from a `../rendezvous-server` over STUN, then
fetches a URL through that transport. Without a URL it prints the config.

One server:

```sh
go run ./examples/rendezvous-client -secret s3cret -servers 203.0.113.1:3478 \
  https://ipinfo.io/json
```

Several servers, each the same binary on another host, with the client
rotating through them. The secret and the clock pick which one is current,
so a censor who blocks the one they saw this period loses it at the next.
The list and its order must match what the operator uses:

```sh
go run ./examples/rendezvous-client -secret s3cret \
  -servers 203.0.113.1:3478,198.51.100.7:3478,[2001:db8::5]:3478 \
  https://ipinfo.io/json
```

With several servers the client tries the current period's choice first,
then the neighbouring periods (`-skew`), so a modest clock difference still
works. Add `-v` to see each candidate and each STUN transaction.

The clock matters with one server too. Every message carries the time it was
sent, and the server only accepts it within its clock-skew window (5 minutes
by default). Outside that window the server answers as a plain STUN server,
so the client just reports that it got no response. Check the clock first
when an exchange that should work times out.
