<p align="center">
  <img src="docs/media/chimera-andromeda-banner.svg" alt="Chimera Morph Andromeda 1.0, VTM Labs modular VPN architecture" width="100%">
</p>

# CHIMERA · Morph Andromeda

**An adaptive, modular VPN architecture for Windows and Linux, developed by VTM Labs.**

Chimera combines an independent policy engine with an external AmneziaWG backend, adaptive connection management and native network protection. Its desktop client presents a simple local interface while the engine manages transport selection, connection state and recovery.

[Download](#download) · [Getting started](#getting-started) · [Go and Python](#use-it-from-go-or-python) · [Status](#status) · [Architecture](docs/ARCHITECTURE.md) · [Changelog](CHANGELOG.md) · [VTM Labs](https://vtmlabs.top)

[![CI](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/workflows/ci.yml/badge.svg)](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/chimera-morph)](https://pypi.org/project/chimera-morph/)
[![Go module](https://pkg.go.dev/badge/github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk.svg)](https://pkg.go.dev/github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk)

## Download

**Current version: 1.0.5** (pre-release). All files and checksums are on the [release page](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/tag/v1.0.5).

| | Intel/AMD (AMD64) | ARM64 |
| --- | --- | --- |
| Windows app | [zip](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.0.5/chimera-1.0.5-windows-amd64.zip) | [zip](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.0.5/chimera-1.0.5-windows-arm64.zip) |
| Linux app | [tar.gz](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.0.5/chimera-1.0.5-linux-amd64.tar.gz) | [tar.gz](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.0.5/chimera-1.0.5-linux-arm64.tar.gz) |
| Linux server | [tar.gz](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.0.5/chimera-server-1.0.5-linux-amd64.tar.gz) | [tar.gz](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.0.5/chimera-server-1.0.5-linux-arm64.tar.gz) |

Do not use 1.0.0 or 1.0.1: their Windows app cannot connect. In 1.0.2, if the Windows app crashes, traffic continues without the VPN. In 1.0.3, the Windows app may need OFF and ON after joining another network.

## Getting started

Chimera connects to a server that you run yourself.

1. **Server:** set up a Linux server with one command. Follow the [server setup guide](docs/SERVER-SETUP.md); it also creates the profile for your first device.
2. **Windows app:** unpack the zip and run `Install-Chimera.cmd`. See [Testing Chimera on Windows](docs/WINDOWS-TEST.md).
3. **Linux app:** unpack the archive and run `sudo ./chimera`.
4. Add the profile in the app and press **ON**.

Keep profiles and private keys confidential.

## Use it from Go or Python

**Go:** 23 reusable parts of Chimera as one module, without the VPN backend and the QUIC transport. See the [Go module guide](tools/go_module/README.md).

```sh
go get github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk@latest
```

**Python:** turn the installed Chimera app on and off and read its status. See the [Python guide](python/README.md) and [PyPI](https://pypi.org/project/chimera-morph/).

```sh
pip install chimera-morph
```

## What is in this repository?

- **Full source** for the Windows and Linux desktop client, Linux server, independent core, platform components and backend integration.
- **Autopilot and Morph:** two backup tunnels kept ready, port and IP hopping, connection monitoring, adaptive transport selection and traffic-shaping modules.
- **Transport layer:** direct UDP, QUIC/HTTP3 and TCP/TLS paths through the current backend integration.
- **Security components:** hybrid ML-KEM-768 and X25519 key-renewal logic, private configuration storage, network protection and recovery.
- **Developer tooling:** pinned dependency preparation, CI, packaging, regression tests, SDK assembly and offline developer-kit assembly.

These describe the implementation and build scope, not a guarantee of security, reliability or interoperability on every network.

## Architecture

![Frozen target architecture](docs/media/chimera-andromeda-architecture.svg)

*Conceptual target architecture; the implementation map below describes the current code.*

The core owns application and connection policy. Carriers, operating-system adapters and the VPN backend are separate component boundaries. The [implementation map](docs/ARCHITECTURE.md) identifies the actual modules; the [frozen architecture target](docs/FROZEN-TARGET.md) retains the longer-term requirements, including privilege separation, multipath and a second backend.

## Platforms and distribution

![Platform architecture targets](docs/media/chimera-andromeda-platforms.svg)

## Status

Chimera is experimental. Version 1.0.5 passed all 18 jobs of its CI, package build and [qualification](docs/RELEASE-QUALIFICATION.md) on GitHub's machines, for AMD64 and ARM64.

| Tested | Not tested yet |
| --- | --- |
| Linux app through a Linux server: full tunnel, DNS, hopping between ready tunnels, ports and server addresses, moving between networks, no leaked packets | Browsing from a Windows device through a live server |
| Windows installer, tunnel adapter and kill switch, also after a crash or a change of network | Real mobile or censored networks |
| Server installation, restart and removal | Long-running stability |
| Race tests, fuzzing and a scan for known vulnerabilities | Independent security review |

The packages are not code-signed, so Windows may warn before running them. Details are in the [project status](docs/PROJECT-STATUS.md).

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

## Explore the source

| Component | Purpose |
| --- | --- |
| [apps/chimera](apps/chimera) | Client, local UI and server entry point |
| [chimera-core](chimera-core) | Controller, contracts, configuration, policy, PQ, mobility, Morph and Genome |
| [transport](transport) | Network carriers, platform network operations and Netguard |
| [integration](integration) | AmneziaWG adapter and configuration compatibility |
| [platform](platform) | Configuration storage and resource monitoring |
| [deploy](deploy) | Windows installation and Linux server deployment |
| [python](python) | The `chimera-morph` Python package |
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
