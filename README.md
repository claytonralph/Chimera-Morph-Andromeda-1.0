<p align="center">
  <img src="docs/media/chimera-andromeda-banner.svg" alt="Chimera Morph Andromeda 1.0, VTM Labs modular VPN architecture" width="100%">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-Apache--2.0-315675?style=flat-square" alt="Apache 2.0 licence"></a>
  <a href="docs/PROJECT-STATUS.md"><img src="https://img.shields.io/badge/public%20repository-documentation%20stage-c78936?style=flat-square" alt="Documentation stage"></a>
  <a href="docs/ARCHITECTURE.md"><img src="https://img.shields.io/badge/architecture-frozen-17899d?style=flat-square" alt="Frozen architecture"></a>
  <a href="docs/ARCHITECTURE.md#platform-adapters"><img src="https://img.shields.io/badge/platform%20targets-Linux%20%7C%20Windows-496c9b?style=flat-square" alt="Linux and Windows targets"></a>
  <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-responsible%20disclosure-277e80?style=flat-square" alt="Security policy"></a>
</p>

<p align="center">
  <a href="#overview">Overview</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#engineering-pillars">Engineering</a> ·
  <a href="#platform-targets">Platforms</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#ecosystem">Ecosystem</a> ·
  <a href="#support-vtm-labs">Support</a>
</p>

---

> [!IMPORTANT]
> **Public repository status: documentation and project policies.** This repository does not yet publish the application source, SDK packages, executables or installers. The **1.0** designation describes the intended programme, not an available or independently certified production release. See the [project status](docs/PROJECT-STATUS.md) and [release policy](docs/RELEASE-POLICY.md).

## Overview

**Chimera Morph Andromeda** is a modular VPN engineering programme that gives Chimera its own policy, intelligence, control plane and diagnostics, independently of any interchangeable external VPN backend.

The frozen target architecture separates an independent security and control core from native Linux/Windows networking, the Morph / Genome packet-shaping layer, five transport carriers and the external backend adapter boundary.

**Architecture and research:** Dr. Ralph Clayton · [VTM Labs](https://vtmlabs.top/)

## Architecture

<p align="center">
  <img src="docs/media/chimera-andromeda-architecture.svg" alt="Diagram of the independent Chimera core and distinct platform, carrier and external backend boundaries" width="100%">
</p>

<p align="center"><em>Conceptual target architecture, not a diagram of verified runtime coverage.</em></p>

The independent Chimera core owns admission, policy, control, data-plane intelligence and diagnostics. OS-native adapters execute authorised operations only. Carrier implementations move opaque encrypted packets, and backend adapters translate through independent contracts without becoming the policy owner.

[Detailed frozen architecture](docs/ARCHITECTURE.md) · [Privilege boundary](docs/ARCHITECTURE.md#privilege-boundary) · [Public project status](docs/PROJECT-STATUS.md)

## Engineering pillars

| Layer | Role within the frozen target |
| :--- | :--- |
| **Control plane** | Controller, transport control, mobility, recovery, configuration and peer state |
| **Security plane** | PQ Engine, PQ lifecycle, Netguard policy, peer authentication, secrets and policy checks |
| **Data plane** | Dataplane and BioCore |
| **Diagnostics plane** | Events, counters, field debugging and health/status model |
| **Morph / Genome** | Chimera-owned packet shaping, padding, junk packets and header shaping |
| **Carrier layer** | Direct UDP, QUIC, HTTP/3, multipath and TCP/TLS |
| **Backend contract** | Capability negotiation, events and conformance across independent external backends |

These are architectural responsibilities. Individual capabilities require implementation, integration and release-specific verification before being labelled supported.

## Platform targets

<p align="center">
  <img src="docs/media/chimera-andromeda-platforms.svg" alt="Linux and Windows native platform targets attached to the shared independent Chimera core" width="100%">
</p>

| Target | Native responsibilities | Release status |
| :--- | :--- | :--- |
| **Linux** | TUN, nftables, routing, DNS, namespaces, systemd | Target for intended initial 1.0 subset; no binaries published in this repository |
| **Windows** | Wintun, WFP, routing, DNS, DPAPI, services | Architectural target; separately qualified support not established by this repository |
| **Developer interfaces** | Independent contracts, CLI / tooling, controller API | Planned public distribution; no SDK or module package published here |

### Intended initial 1.0 subset

The existing [release policy](docs/RELEASE-POLICY.md) identifies **Linux, tested carriers and mandatory PQ protection at connection time** as the intended initial subset. Windows and the other carriers remain in the broader target. Source availability, compilation, integration and native operational qualification are different milestones.

When publicly distributed, a release should identify its exact source revision, supported platforms, checked functionality, checksums, third-party notices and limitations. Do not treat this documentation as certification evidence.

## Documentation

| Resource | Purpose |
| :--- | :--- |
| [Architecture](docs/ARCHITECTURE.md) | Frozen architecture, privilege boundaries and module responsibilities |
| [Project status](docs/PROJECT-STATUS.md) | Publication scope and status terminology |
| [Release policy](docs/RELEASE-POLICY.md) | Evidence and publication requirements |
| [Dependency policy](docs/DEPENDENCIES.md) | Third-party inventory policy |
| [Security](SECURITY.md) | Responsible vulnerability reporting |
| [Contributing](CONTRIBUTING.md) | Contribution scope and workflow |
| [Third-party notices](THIRD-PARTY-NOTICES.md) | External components and licence boundaries |
| [Changelog](CHANGELOG.md) | Public documentation history |

## Ecosystem

VTM Labs maintains independent research and engineering projects spanning cryptography, secure communications and networking. These are **related research efforts, not assertions of shared runtime dependencies**.

| Project | Focus |
| :--- | :--- |
| **[Chimera Morph Andromeda](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0)** | Modular VPN architecture and native networking |
| **[EVA-GALAXY](https://github.com/claytonralph/Eva-Galaxy)** | Flying Key (FK-1) secure communications research |
| **[EVA-GALAXY KEYFORGE](https://github.com/claytonralph/Eva-Galaxy-KEYFORGE)** | Entropy and cryptographic randomness research |
| **[EVA-GALAXY VAULT](https://github.com/claytonralph/EVA-Galaxy--VAULT)** | Encrypted archiving and authenticated exchange |
| **[EVA-GENESIS GOLD168](https://github.com/claytonralph/Eva-Genesis-Gold168)** | Experimental symmetric cryptographic architecture |

## Support VTM Labs

Support independent scientific research, open-source engineering and laboratory hardware. Contributions are voluntary.

| Network | Donation address |
| :--- | :--- |
| **Zcash (ZEC)** | `t1g4FKjmc4jxvVKZVRYesgHjzryFJx7SwPE` |
| **Bitcoin (BTC)** | `bc1qtwyqjs53ea3hfhnwer49zag5w6wnqezf3rljxp` |
| **Litecoin (LTC)** | `ltc1qhsjqh3lt6uvg6h7upx959rkml070yk7ul99f9m` |

Verify the address and select the correct native cryptocurrency network before transferring any funds. Donation details are shared with the public VTM Labs / EVA-GALAXY repository; Chimera does not handle donations in its software.

## Licence and acknowledgements

Original eligible Chimera contributions in this repository are provided under [Apache License 2.0](LICENSE). External backends and other third-party components retain their own licences, attribution and distribution obligations. See [Third-party notices](THIRD-PARTY-NOTICES.md) and [release policy](docs/RELEASE-POLICY.md).

No affiliation with or endorsement by WireGuard, AmneziaWG or other upstream projects is implied.

<p align="center">
  <strong>CHIMERA MORPH · ANDROMEDA 1.0</strong><br>
  <a href="https://vtmlabs.top/">VTM Labs</a> · <a href="docs/ARCHITECTURE.md">Architecture</a> · <a href="SECURITY.md">Security</a> · <a href="https://github.com/claytonralph/Eva-Galaxy">EVA-GALAXY</a><br>
  © 2026 Dr. Ralph Clayton
</p>
