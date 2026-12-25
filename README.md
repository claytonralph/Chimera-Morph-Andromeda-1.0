<p align="center">
  <img src="docs/media/chimera-andromeda-banner.svg" alt="Chimera Morph Andromeda 1.0, VTM Labs modular VPN architecture" width="100%">
</p>

# CHIMERA · Morph Andromeda

**An adaptive, modular VPN architecture for Windows and Linux, developed by VTM Labs.**

Chimera combines an independent policy engine with an external AmneziaWG backend, adaptive connection management and native network protection. Its desktop client presents a simple local interface while the engine manages transport selection, connection state and recovery.

[Architecture](docs/ARCHITECTURE.md) · [Build from source](#build-from-source) · [Server setup](docs/SERVER-SETUP.md) · [Release qualification](docs/RELEASE-QUALIFICATION.md) · [VTM Labs](https://vtmlabs.top)

[![CI](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/workflows/ci.yml/badge.svg)](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/workflows/ci.yml)

## What is in this repository?

- **Full R24 source** for the Windows and Linux desktop client, Linux server, independent core, platform components and backend integration.
- **Autopilot and Morph:** connection monitoring, adaptive transport selection and traffic-shaping modules.
- **Transport layer:** direct UDP, QUIC/HTTP3 and TCP/TLS paths through the current backend integration.
- **Security components:** hybrid ML-KEM-768 and X25519 key-renewal logic, private configuration storage, network protection and recovery.
- **Developer tooling:** pinned dependency preparation, CI, packaging, regression tests, SDK assembly and offline developer-kit assembly.

These describe the implementation and build scope, not a guarantee of security, reliability or interoperability on every network.

## Architecture

![Frozen target architecture](docs/media/chimera-andromeda-architecture.svg)

*Conceptual frozen architecture; the implementation map below describes R24.*

The core owns application and connection policy. Carriers, operating-system adapters and the VPN backend are separate component boundaries. The [R24 implementation map](docs/ARCHITECTURE.md) identifies the actual modules; the [frozen architecture target](docs/FROZEN-TARGET.md) retains the longer-term requirements, including privilege separation, multipath and a second backend.

## Platforms and distribution

![Platform architecture targets](docs/media/chimera-andromeda-platforms.svg)

| Deliverable | AMD64 | ARM64 | Description |
| --- | --- | --- | --- |
| Windows desktop | Build passed | Build passed | CMD/PowerShell installer and local desktop web UI |
| Linux desktop | Build passed | Build passed | Native executable with local desktop web UI |
| Linux server | Build passed | Build passed | Server executable and systemd setup |
| Complete source | Included | Included | Go workspace, tools, deployment and documentation |
| Go SDK | 26 modules | 45 packages | Reusable local workspace modules |
| Developer kit | Linux AMD64 | — | Source, SDK, Go toolchain and pinned offline dependencies |

**Current source version: 1.0.3.** Use it instead of 1.0.0 and 1.0.1: those packages cannot connect on Windows, and their installed Linux server does not start its port 443 transports or VPN DNS. See the [changelog](CHANGELOG.md).

**Version 1.0.0 (R24): build-complete candidate.** The [release folder](Releases/v1.0.0/RELEASE-NOTES.md) contains the six application/server builds, full source, SDK, split developer kit, evidence and SHA-256 manifests. Follow the [reconstruction instructions](Releases/v1.0.0/RELEASE-NOTES.md) for the developer kit. These packages are the original R24 build, not a build of the subsequent native qualification corrections on main. Native qualification, rebuild and signing are pending; a checked-in package folder is not an independently certified or signed release. Track current engineering runs in [GitHub Actions](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions).

## Local engineering evidence

Original local build and static-analysis checks passed. The first GitHub qualification passed the full 28-target fuzz job, both platforms’ vet and Linux staticcheck, and release integrity; the Linux Genome test and four additional Windows tests failed. See the [native runner findings](docs/R24-RUNNER-FINDINGS.md) for the correction and remaining gates. No test waiver was applied. See the [R24 local qualification record](docs/R24-LOCAL-QUALIFICATION.md) and [mandatory release checks](docs/RELEASE-QUALIFICATION.md).

## Use it from Go or Python

**Go:** 23 reusable parts of Chimera as one module, without the VPN backend and the QUIC transport. See the [Go module guide](tools/go_module/README.md).

```sh
go get github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk@latest
```

**Python:** turn the installed Chimera app on and off and read its status. See the [Python guide](python/README.md) and [PyPI](https://pypi.org/project/chimera-morph/).

```sh
pip install chimera-morph
```

## Build from source

Requirements: Go **1.27.5**, Python 3 and a shell for the packaging tools.

```sh
go mod download all
python3 -B tools/prepare_awg.py
python3 -B tools/prepare_quic.py
go build -o chimera ./apps/chimera
GOOS=windows go build -o chimera.exe ./apps/chimera
go build -o chimera-server ./apps/chimera/cmd/chimera-server
```

Preparation verifies the pinned upstream modules and introduces local workspace replacements. Do not commit the generated `go.work` modifications.

To build distribution packages, see the scripts in [tools/ci](tools/ci), including `package-app.sh`, `package-server.sh` and `package-extras.py`. Contributor checks and their prerequisites are documented in [CONTRIBUTING.md](CONTRIBUTING.md). Local builds alone do not release binaries.

## Getting started

- **Linux server:** follow the [server setup guide](docs/SERVER-SETUP.md) on an authorised Linux host.
- **Windows client:** use the packaged installer; follow the [Windows acceptance plan](docs/WINDOWS-TEST.md).
- **Linux client:** run the built client on a suitable Linux host, follow its local interface and add a device profile from a server you administer.

Keep device profiles and private keys confidential.

## Explore the source

| Component | Purpose |
| --- | --- |
| [apps/chimera](apps/chimera) | Client, local UI and server entry point |
| [chimera-core](chimera-core) | Controller, contracts, configuration, policy, PQ, mobility, Morph and Genome |
| [transport](transport) | Network carriers, platform network operations and Netguard |
| [integration](integration) | AmneziaWG adapter and configuration compatibility |
| [platform](platform) | Configuration storage and resource monitoring |
| [deploy](deploy) | Windows installation and Linux server deployment |
| [tools](tools) | CI, source preparation, boundary checks and packaging |
| [docs](docs) | Architecture, status, release gates and engineering history |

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

## Licence and security

Original Chimera code is distributed under [Apache License 2.0](LICENSE); seven derived Go files remain MIT and upstream dependencies retain their respective licences. See [licence scope](LICENSE-SCOPE.md), [NOTICE](NOTICE) and [third-party notices](THIRD-PARTY-NOTICES.md). Chimera is not affiliated with WireGuard or AmneziaWG.

Independent security review and responsible disclosure are welcome. Follow [SECURITY.md](SECURITY.md); do not submit private keys or sensitive logs to public issues.

---

**Project Chimera · VTM Labs · 2026**
