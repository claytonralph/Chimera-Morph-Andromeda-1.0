# Controller

Module `chimera.dev/controller`: the part of Chimera that decides how the
tunnel travels. Standard library only; it never imports a VPN backend.

- `intelligence` reads the connection (round trips, loss, handshakes, how and
  when connections die, throughput) and names what the network is doing:
  plain-VPN blocking, UDP blocking, deep inspection, connections cut after a
  fixed time, speed caps, slow decline. It turns that into a plan.
- `autopilot` carries out the plan: which transport carries the tunnel
  (direct UDP, QUIC, HTTP/3 or TLS on 443), when to move, when to come back,
  connection renewal before a kill timer, and the Morph posture.
- `telemetry` holds the session's health and diagnostics: `connectionhealth`
  (is the tunnel actually passing traffic), `sessiondiag` (the bounded,
  redacted diagnostics the app and server export) and `diagnostics`.
- `testkit/faultlab` simulates hostile networks for tests.

The adapter (`integration/awg`) feeds observations in and applies the
decisions; the app shows the result under Features.

Run `go test ./...` from this directory.
