# Connection health engine

Independent, advisory health classification for one VPN activation. Go standard library only. This package supplements existing controller telemetry (latency/score) and the diagnostic journal (the `diagnostics` package next to this one); neither is replaced. No backend, carrier, platform, privilege or cryptography operations are performed.

## Integration contract

- Create `New(Config{Freshness: ..., RequiredSuccesses: ...})` with explicit policy-approved values. The test examples use 10 or 15 seconds and two successful probes; these are lab values, not production defaults.
- Call `Begin(generation, now)` on an authorised activation. Generations must strictly increase within a tracker. Keep one tracker per connection; scopes are local to that tracker and are not security credentials.
- Pass the captured current scope to `Observe`. Record `HandshakeObserved` only after independently establishing authenticated peer evidence for the current epoch. Do not treat backend-active flags or byte counters as authentication.
- Before each authenticated, peer-bound tunnel probe, call `IssueProbe(scope, now)`. Carry its opaque ticket to completion; `CompleteProbe` accepts only the latest ticket issued by the same tracker. Do not relabel old results. Success requires the actual intended tunnel exchange, not a generic connectivity check. Failure and Unknown both prevent operational status. A late completion is classified Unknown. Only one outstanding ticket is retained; overlapping issuance supersedes the older one.
- `ReceiveWorkerStopped`, `NetworkChanged`, `RecoveryStarted`, `RebindSucceeded`, `RecoveryFailed`, `RecoveryExhausted`, `SecurityBlocked` and `Stopped` invalidate earlier evidence and return a new epoch. Recovery outcomes require a preceding RecoveryStarted. After recovery, obtain new authentication evidence and fresh successful probes. Do not fabricate a new handshake from a successful rebind. Current authoritative fault/security events must be admitted by the controller with its current scope, after independently verifying event identity; a stale callback cannot simply be relabelled. Enforcement remains the caller's responsibility even if a diagnostic event is rejected.
- Serialize lifecycle decisions in the owning controller. Use local admission timestamps from a single monotonic clock, including for Read. Equal times are ordered by admission; backwards timestamps are rejected. Read advances the clock watermark and expires evidence. Producers must handle rejected events and never continue displaying a cached operational snapshot as current after a Read error. On a suspend/network event, invalidate the epoch; native suspend detection and clock behaviour are not implemented here.
- Evaluate `Read(now)` at publication and on a scheduled health tick; no internal timer or goroutine. Old success evidence is not continuous uptime or proof of leak prevention. Authenticated without fresh traffic is not operational. Failed remains terminal until stop or a new authorised generation.
- Do not infer Success from an event's label without validating the probe source. Keep security enforcement outside this package.

## Evidence and limits

`testdata/field-stall.json` contains only relative elapsed milliseconds and success/failure booleans extracted from the owner's 43 recorded samples (one success, 42 dial failures). No raw network fingerprints, addresses, keys or profile data are copied. The replay supplies an initial authentication observation, and models completed observations as synthetic zero-duration probes; it verifies classification, not actual traffic or latency.

The new race tests cover handshakes, stale/duplicate/superseded tickets, cross-tracker ticket rejection, failures and unknowns, expiry, backwards time, terminal states, network changes, concurrent access and 1,000 simulated fault-recovery cycles per repetition. The app uses it for the connection status it shows. Licensed under Apache-2.0.
