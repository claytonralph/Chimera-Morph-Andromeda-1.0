# chimera.dev/transportcontrol

Liveness and retry policy for a Chimera session, independent of any VPN
backend.

- `DecideRetransmit` and `ArbitrateRetry` decide when a handshake retry is
  exhausted and in which order the failover strategies run (verified IP first,
  then home fallback, then endpoint failover).
- `ObserveRetry` and `ObserveSessionEstablished` feed handshake outcomes into
  Morph's adaptive feedback.
- `recovery` decides when a stopped receiver is reopened.

The AmneziaWG adapter (`integration/awg`) owns the actual timers, sockets and
keys; this module only returns decisions. Licensed under Apache-2.0.
