# Bounded diagnostic event journal

A bounded, typed journal of what happened during one session (start, stop,
recovery, counters), which the app and server export as a redacted diagnostic
bundle. Standard library only.

## Semantics

- A host starts a strictly increasing local generation ordinal using `Begin`.
  A new generation discards the previous bounded history; export first if it is
  needed. Ordinals are not session tokens or peer identifiers.
- `Record` accepts typed events only. Use local UTC observation timestamps and
  handle rejected stale, closed, invalid or backwards observations explicitly.
  Equal timestamps are accepted in journal sequence order. Concurrent arrival
  order is not proof of causal order across producers or machines.
- `End` marks the generation closed. Repeated stop or later events are rejected.
- Capacity is fixed at creation (1 to 4096 events). Oldest events are evicted;
  the snapshot includes accepted and evicted counts. It is not a full audit log.
- Snapshots are isolated copies. `WriteBundle` exports one snapshot to a
  caller-supplied writer as `diagnostics.json` within a ZIP; no filesystem scan,
  raw log text, private keys, configuration, tokens, endpoint fields or paths.
  Typed strings are allowlisted. Numeric fields and timestamps must still be
  populated honestly by trusted adapters, not used to encode secrets. Even
  redacted traffic counts and times can be sensitive; share only with consent.
- Handshake, receive-worker stop, recovery attempt, unverified rebind and actual
  probe results are different observations. The journal does not decide live
  health, authorise recovery, measure uptime or claim native qualification.
- Write errors propagate. Caller owns atomic output, file permissions, export
  rate limits, and destination lifecycle. No direct privileged operations.

## Where it is used

`apps/chimera/internal/sessiondiagnostics` records each session into a journal.
The desktop app exports it through its local, authenticated page.
`chimera-server --diagnostic-bundle FILE` writes one when the session ends,
through `apps/chimera/internal/diagnosticexport`, which validates and repacks
the bundle before publishing it.

Example (observational only):

```go
j, err := diagnostics.New(512)
if err != nil { return err }
if err = j.Begin(1, time.Now()); err != nil { return err }
if err = j.Record(diagnostics.Observation{
    Generation: 1, At: time.Now(), Component: diagnostics.Recovery,
    Kind: diagnostics.RebindSucceeded,
}); err != nil { return err }
// Rebind success does not establish traffic health.
return j.WriteBundle(destination)
```

No third-party dependencies. Licensed under Apache-2.0.
