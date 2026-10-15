# Rendezvous server

A STUN server that hands a transport config to clients holding a shared
secret. To anyone else it is an ordinary STUN server. See
`x/rendezvous` for the mechanism and `../rendezvous-client` for the
matching client.

```sh
go run ./examples/rendezvous-server -secret s3cret -listen :3478 \
  -descriptor 'ss://...'
```

The descriptor is any config `x/configurl` understands. The client dials
through it, so the data path reuses a transport that already works and the
test isolates the rendezvous.

To rotate across several servers, run one of these on each host with the
same `-secret` and give the client the list with `-servers`. The servers
need nothing else; only the client's choice rotates.

Keep the host's clock synchronised. The server only accepts a client's
message within 5 minutes of its own clock, and treats anything else, like a
message it has already seen, as coming from a stranger. Run with `-v` to log
messages refused for their time.
