# chimera.dev/coreruntime

Backend-neutral composition root for Chimera Core. It switches on and runs the
independent engines through `chimera.dev/contracts` only. It does not import
WireGuard, AmneziaWG or any adapter. `TestIndependentTreesNeverImportBackends`
fails the build if any Core, transport, platform or PQ-lifecycle source or
`go.mod` references a backend.

| Piece | What it activates | Backend requirement |
| --- | --- | --- |
| `Features` / `FromProfile()` / `DeviceConfig()` / `Stages()` | Morph, Timing, Safety, Genome and Evolution (through `genomeengine`), BioCore observer, fusion, cognitive, survival and memory, and the read-only research bundle (through `morphengine`) | none |
| `MobilityController` | Scheduled port hopping, scheduled configured-IP hopping, automatic failover, verified-IP failover, home fallback, TransportControl retry arbitration, send-error limiter | `contracts.CapabilityPeers` |
| `Inventory()` / `ModuleStatuses()` | Lists every module with its activation state, from what the running session reports | none |

The per-packet side (Dataplane packet runtime, Morph pacing, Genome accounting,
BioCore evidence, PeerState and transport health) runs on the plaintext side of
the tunnel. The AmneziaWG adapter wires it in `integration/awg/tun.go`, using
the `DeviceConfig` built here.

Mobility, as the AmneziaWG adapter uses it (`integration/awg/mobility_runner.go`):

```go
m, err := coreruntime.NewMobilityController(backend, generation, policy, handshakes, logf)
// call m.Tick(ctx, time.Now()) every second; m.Status() reports the current path.
```

Outer-packet padding is not done here. Encrypted packets cannot be padded from
outside the backend. It needs a backend that advertises `CapabilityNativeMorph`,
or a Chimera carrier with its own framing (the padded TLS carrier does this).
