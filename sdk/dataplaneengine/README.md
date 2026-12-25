# chimera.dev/dataplaneengine

The per-packet side of Chimera, on the plaintext side of the tunnel: the packet
runtime that applies Morph pacing and padding decisions, Genome accounting and
BioCore observation to each peer's traffic.

- `sendpolicy` holds the outbound send policy.
- `trafficguard` limits repeated send-error logging per peer.

The AmneziaWG adapter wires this runtime in `integration/awg/tun.go`. It does
not import any VPN backend. Licensed under Apache-2.0.
