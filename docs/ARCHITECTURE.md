# R24 implementation architecture

![Frozen Chimera architecture](media/chimera-andromeda-architecture.svg)

*Conceptual target diagram; table below identifies the implementation.*

This map describes the published R24 source, not a proof of runtime enforcement or certification. The [frozen architecture target](FROZEN-TARGET.md) remains the controlling design record.

| Layer | Current source |
| --- | --- |
| Applications | `apps/chimera` (client, local UI, server and tools) |
| Policy and lifecycle | `chimera-core/controller`, `coreruntime`, `transportcontrol`, `mobilityengine`, `peerstate` |
| Configuration and contracts | `configengine`, `contracts`, `devicepolicy` |
| Data and adaptive shaping | `dataplaneengine`, `morphengine`, `genomeengine` |
| Security and diagnostics | `pq`, `releaseverify`, `resourcemonitor`, `enduranceanalysis` |
| Carriers and networking | `transport/quicbridge`, `tlsbridge`, `door`, `platform`, `netguard` |
| Platform state | `platform/configstorefs`, `resourceprobe`, `transport/winsecret` |
| Backend integration | `integration/awg`, `integration/awg/configcompat` |

The independent core is checked by `tools/core_boundary.py` and Go boundary tests. Build-time preparation verifies pinned external AmneziaWG and quic-go modules before applying the integration hooks. The runtime composition belongs to the application, not the backend.

## Long-term design requirements

The frozen target preserves five carriers (direct UDP, QUIC, HTTP/3, multipath, TCP/TLS), mandatory privilege separation, authenticated IPC, capability negotiation against at least two backends, diagnostics and the independent core. Source publication does not establish that all these requirements have been completed. In particular, multipath, the second wireguard-go backend and the full privilege-boundary certification are not advertised as qualified R24 features.

See [project status](PROJECT-STATUS.md), [local evidence](R24-LOCAL-QUALIFICATION.md) and [release policy](RELEASE-POLICY.md).
