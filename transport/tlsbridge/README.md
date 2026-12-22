# chimera.dev/tlsbridge

The TCP/TLS carrier. It moves the tunnel's encrypted UDP packets over one TLS
connection (normally TCP 443), for networks that block or throttle UDP. The
AmneziaWG adapter (`integration/awg/carrier*.go`) starts and supervises it;
this module does not touch TUN devices, routes, DNS or the firewall.

## Two ways to listen

**Door mode** (`ListenerConfig.Door`; `chimera-setup.sh` turns it on together
with Autopilot) makes the server look like an ordinary website. Every visitor gets the site's
certificate and a normal TLS 1.2/1.3 handshake offering `h2` and `http/1.1`;
no client certificate is requested. A device connects the same way, using
uTLS's Chrome profile so its ClientHello matches Chrome's published JA4
fingerprint (a test pins this), then sends a short knock: a proof from
`chimera.dev/door`, which is the device certificate plus a signature over this
connection's TLS exporter value, so it cannot be replayed on another
connection. A valid knock enters the tunnel. Anything else, whether an HTTP
request, junk, an unknown device or a replayed knock, is handed to the website
together with the bytes already read. Plain HTTP on the port gets the answer
an HTTPS server would give.

One door listener carries many devices (`DoorConfig.MaxSessions`, default
64), each with its own loopback UDP socket so the backend sees every device at
its own address. A device may hold four sessions at once, for example while
reconnecting; beyond that its oldest session ends. Handshakes and website
visits share a bounded pool of slots, and one remote address may hold at most
32 of them.

**Mutual-TLS mode** (no `Door`) admits only clients whose certificate matches
one of the configured SHA-256 pins (1 to 64), with explicit CA trust on both
sides. Unauthenticated visitors are refused. The listener has one exclusive
backend endpoint; a second client is rejected rather than allowed to take
over a running session.

## Framing

Each direction carries a stream of length-prefixed packets (1 to 4096 bytes).
With `Padded` set on both ends, every packet is zero-padded up to a multiple
of 256 bytes, so small packets such as keepalives and handshakes are not
visible by their size on the wire. Both ends must use the same format; there
is no fallback from one to the other.

## Client side

`StartClientMode` and `StartClientDoor` return a `ClientWorker` for one
connection. The local UDP socket is opened only after the server has admitted
the client. A worker never reconnects by itself: the adapter decides when to
start a new one. `Running`, `Done`, `Wait`, `Close` and `Stats` report its
state.

## Relay

`RelayWithMetrics` joins one admitted session to one connected loopback UDP
socket. Packets waiting in the 64-packet queue are coalesced into a single
TLS write (at most 64 packets or 16 KiB). A refused datagram while the backend
restarts is dropped without ending the session. `RelayMetrics` counts reads,
writes, coalescing and queue back-pressure; on Linux it also reports kernel
receive-queue drops on the UDP socket (`SO_RXQ_OVFL`). These counters are
diagnostics, not proof of delivery.

Handshake and admission time out after 8 seconds and a frame write after 5.
Managed sessions end after two minutes with no complete packet in either
direction (`DefaultReadIdle`).

## Credentials

`LoadCredentials` and `LoadDoorClientCredentials` read bounded regular files
(4 MiB each) and refuse a private key that other users can read: owner-only
permission bits on Linux, the Chimera ACL check on Windows. Secret key
contents are never logged.

## Tests

From this directory, with Go 1.27.3:

```sh
go test -race ./...
go vet ./...
```

Licensed under Apache-2.0.
