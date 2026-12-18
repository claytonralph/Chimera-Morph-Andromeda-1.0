<div align="center">

# Chimera Morph Andromeda 1.0

**Modular VPN framework · Independent Chimera core · Replaceable backends**

[![Licence: Apache 2.0](https://img.shields.io/badge/licence-Apache%202.0-blue.svg)](LICENSE)
[![Status: documentation only](https://img.shields.io/badge/status-documentation%20only-orange.svg)](docs/PROJECT-STATUS.md)
[![Target platforms: Linux | Windows](https://img.shields.io/badge/target-Linux%20%7C%20Windows-informational.svg)](docs/ARCHITECTURE.md#platform-adapters)
[![Security policy](https://img.shields.io/badge/security-policy-green.svg)](SECURITY.md)

[Architecture](docs/ARCHITECTURE.md) ·
[Project status](docs/PROJECT-STATUS.md) ·
[Release policy](docs/RELEASE-POLICY.md) ·
[Contributing](CONTRIBUTING.md) ·
[Security](SECURITY.md)

</div>

---

> [!IMPORTANT]
> **This repository is in its public preparation stage and contains documentation and project policies only.**
> Application source, third-party components, executables and installation packages have not been published here.
> The 1.0 name identifies the intended release, not an available or independently reviewed production release.

## Overview

Chimera Morph Andromeda is a modular VPN engineering project designed around an independent Chimera-owned core, native platform adapters, independent carrier and backend contracts, network protection and a post-quantum security architecture.

AmneziaWG is the current external backend in the frozen target design, **not the owner of Chimera policy**. The architecture requires a second backend, wireguard-go, and allows future conforming backends.

## Architecture at a glance

```mermaid
flowchart TB
    APP["<b>Applications & public API</b><br/>Windows client · Linux server · CLI / tools · Controller API"]
    CORE["<b>Independent Chimera core</b><br/>Control plane · Security plane (PQ Engine, Netguard)<br/>Data plane (Dataplane, BioCore) · Diagnostics plane"]
    MORPH["<b>Morph / Genome</b><br/>packet shaping layer"]
    PLAT["<b>Native platform adapters</b><br/>Linux: TUN · nftables · systemd<br/>Windows: Wintun · WFP · services"]
    BAB["<b>Backend adapter boundary</b><br/>contract · capability negotiation<br/>event bridge · conformance tests"]
    CARR["<b>Independent carrier layer</b><br/>Direct UDP · QUIC · HTTP/3<br/>Multipath · TCP/TLS"]
    BACK["<b>External backends (replaceable)</b><br/>AmneziaWG fork <i>(current)</i> · wireguard-go <i>(required second)</i><br/>Kernel WireGuard <i>(later)</i> · Future <i>(must pass conformance)</i>"]

    APP --> CORE
    CORE --> PLAT
    CORE --> MORPH
    CORE --> BAB
    MORPH --> CARR
    BAB --> BACK

    classDef core fill:#1f3a68,stroke:#4a7bd0,color:#ffffff
    classDef layer fill:#eef3fb,stroke:#4a7bd0,color:#10213d
    classDef ext fill:#f5f5f5,stroke:#999999,color:#333333,stroke-dasharray:4 3
    class CORE core
    class APP,MORPH,PLAT,BAB,CARR layer
    class BACK ext
```

<sub>Diagram of the frozen <em>target</em> design. It is not a runtime integration map or proof of implementation. Privilege separation (privileged network coordinator, authenticated IPC, restricted unprivileged workers) applies across the stack; see the <a href="docs/ARCHITECTURE.md#privilege-boundary">architecture overview</a>.</sub>

### Core principles

- **Chimera owns policy and intelligence.** The core stays independent of WireGuard and AmneziaWG.
- **Platform adapters** perform OS-native operations only.
- **Carriers** transport opaque encrypted packets.
- **Backend adapters** translate through independent contracts; external backends keep their own licences and are replaceable, subject to conformance and capability negotiation.
- **Privilege separation and authenticated IPC** are mandatory.
- **Diagnostics** are first-class architectural components. BioCore belongs to the data plane.

## Target architecture and intended 1.0 subset

| Area | Full target architecture | Intended initial 1.0 subset |
| --- | --- | --- |
| Platforms | Linux and Windows | Linux |
| Carriers | Direct UDP, QUIC, HTTP/3, multipath, TCP/TLS | Tested carriers |
| Post-quantum protection | PQ Engine and PQ Lifecycle | Mandatory PQ protection at connection time |
| Backends | AmneziaWG fork, wireguard-go, Kernel WireGuard, future conforming backends | Per release qualification |

> [!NOTE]
> The 1.0 subset is a release objective, not a claim that the subset or the complete architecture has been qualified. Windows remains part of the target architecture; its qualification is separate. Architectural changes require explicit approval.

## Documentation

| Document | What it covers |
| --- | --- |
| [Architecture overview](docs/ARCHITECTURE.md) | Frozen boundaries, planes, adapters, carriers, backends and rules |
| [Project status](docs/PROJECT-STATUS.md) | Current stage, release scope and status terminology |
| [Dependency policy](docs/DEPENDENCIES.md) | How dependencies will be recorded once source is published |
| [Release policy](docs/RELEASE-POLICY.md) | What a public release must identify and evidence |
| [Contribution guidelines](CONTRIBUTING.md) | What contributions are welcome at this stage |
| [Security policy](SECURITY.md) | Private vulnerability reporting and security requirements |
| [Third-party notices](THIRD-PARTY-NOTICES.md) | Upstream acknowledgements and licensing obligations |
| [Changelog](CHANGELOG.md) | Project history |

## Licence

The repository's existing [Apache License 2.0](LICENSE) is intended for eligible original Chimera contributions. Third-party components retain their applicable licences and notices. No claim is made that all development components are eligible for relicensing. See the [third-party notices](THIRD-PARTY-NOTICES.md) before distributing any future source release.

No affiliation with or endorsement by upstream projects is implied.
