<p align="center">
  <img src="docs/media/chimera-v130-hero.svg" alt="Chimera Morph Andromeda v1.3.0 — VTM Labs modular VPN architecture" width="100%">
</p>

# CHIMERA | Morph Andromeda

**A self-hosted, modular VPN architecture for Windows, Mac, Linux and Android, developed by VTM Labs.**

Chimera unifies an independent policy core, AmneziaWG backend integration, adaptive connection management, native network protection and hybrid post-quantum key renewal. The desktop application provides a local control interface for connecting to a Linux server you administer yourself.

<p align="center">
  <a href="https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/tag/v1.3.0"><img src="https://img.shields.io/badge/Release-v1.3.0-32bcb4?style=flat-square" alt="v1.3.0 release"></a>
  <a href="https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/workflows/ci.yml"><img src="https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-746ce6?style=flat-square" alt="Apache 2.0 licence"></a>
  <a href="https://pypi.org/project/chimera-morph/"><img src="https://img.shields.io/pypi/v/chimera-morph?style=flat-square" alt="PyPI package"></a>
  <a href="https://pkg.go.dev/github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk"><img src="https://pkg.go.dev/badge/github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk.svg" alt="Go SDK"></a>
</p>

<p align="center">
  <a href="#download"><strong>Download</strong></a> &nbsp;·&nbsp;
  <a href="#getting-started">Getting started</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#developer-sdk">Developer SDK</a> &nbsp;·&nbsp;
  <a href="#verification-and-status">Verification</a> &nbsp;·&nbsp;
  <a href="CHANGELOG.md">Changelog</a> &nbsp;·&nbsp;
  <a href="https://vtmlabs.top">VTM Labs</a>
</p>

## Download

**[Current public release: v1.3.0](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/tag/v1.3.0)** · Pre-release · Windows, Mac, Linux and Android

![Windows, Mac, Linux, Android and Linux server distributions, each for Intel/AMD and ARM64 processors](docs/media/chimera-v130-distributions.svg)

| Distribution | Intel / AMD (AMD64) | ARM64 |
| :--- | :--- | :--- |
| **Windows desktop** | [Download ZIP](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-1.3.0-windows-amd64.zip) | [Download ZIP](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-1.3.0-windows-arm64.zip) |
| **Mac desktop** (macOS 13 or later) | [Download DMG](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-1.3.0-macos-universal.dmg) | the same file, for Apple M processors |
| **Android phone** (Android 8 or later) | [Download APK](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-1.3.0-android.apk) | the same file |
| **Linux desktop** | [Download TAR.GZ](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-1.3.0-linux-amd64.tar.gz) | [Download TAR.GZ](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-1.3.0-linux-arm64.tar.gz) |
| **Linux server** | [Download TAR.GZ](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-server-1.3.0-linux-amd64.tar.gz) | [Download TAR.GZ](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-server-1.3.0-linux-arm64.tar.gz) |

**Developer resources:** [Complete source](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-1.3.0-source.zip) · [SDK bundle](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-1.3.0-sdk.zip) · [Offline developer kit (Linux AMD64)](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-1.3.0-developer-kit-linux-amd64.zip) · [SHA-256 checksums](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/SHA256SUMS)

> Use the current release rather than the historical 1.0.0–1.0.3 packages. Windows connection fixes arrived in 1.0.2, crash-persistent network protection in 1.0.3 and network-change fixes in 1.0.4. See the [changelog](CHANGELOG.md) for details. The application packages are not code-signed, so Windows, macOS and Android warn when you open them the first time.

## What's new in 1.3.0

- **Two servers in a row:** your traffic goes through one of your servers to a second one. The first knows you but not your websites; the second knows the websites but not you.
- **Block ads and trackers** on every device, with one switch. Your own server does it.
- **Your devices in the app:** see which devices your server lets in, and remove one.
- **Speed test** of the connection to your server, and **Find the fastest** among your servers.

Update your server as well: blocking ads and the speed test need it. See the [changelog](CHANGELOG.md) for all changes. Existing profiles keep working.

## What makes Chimera different?

![Engineering pillars: independent policy, native protection, hybrid key renewal](docs/media/chimera-v130-pillars.svg)

| Component | Role |
| :--- | :--- |
| **Independent Chimera Core** | Configuration, session lifecycle, transport policy, connection-health monitoring and backend-neutral contracts. |
| **Autopilot and mobility** | Adaptive connection management, availability monitoring and connection recovery. |
| **Traffic-pattern hiding** | Optional even packet sizes and pace with cover packets, on the device and the server. |
| **Network transports** | Direct UDP and integrated QUIC, HTTP/3 and TCP/TLS carriers. |
| **Netguard** | Native routing, DNS and full-tunnel kill-switch protection using Linux nftables, Windows Filtering Platform, the macOS packet filter and Android's VPN service. |
| **Backup servers** | Moves to another saved server when the chosen one stops answering, behind the same kill switch. Off by default. |
| **Two servers in a row** | A second encrypted tunnel inside the first one, so that no single server knows both you and your websites. Off by default. |
| **Ad and tracker blocking** | The server's own name service refuses names on a public block list, for the devices that ask for it. Off by default. |
| **IPv6** | Carried inside the tunnel and used to reach the server, when the server has it; blocked otherwise. |
| **Hybrid key renewal** | ML-KEM-768 and X25519-based preshared-key renewal inside the established VPN tunnel. |
| **Diagnostics** | Local connection status, resource monitoring, diagnostic export and endurance analysis. |

These are implementation capabilities, not guarantees of security, compatibility or availability on every network.

## Getting started

Chimera requires a **server you operate** and a device profile.

| Role | First step |
| :--- | :--- |
| Linux server | In the app, choose **Servers > Set up a new server**, or follow the [server setup guide](docs/SERVER-SETUP.md) by hand. |
| Windows client | Extract the matching Windows ZIP and run `Install-Chimera.cmd`, also to update. See the [Windows testing guide](docs/WINDOWS-TEST.md). |
| Android client | Open the APK on the phone and allow the installation. See the [Android guide](docs/ANDROID.md). |
| Mac client | Open the DMG, drag Chimera into Applications and open it. The first time, allow it under **System Settings > Privacy & Security**. See the [Mac guide](docs/MAC.md). |
| Linux client | Extract the matching Linux archive and start the desktop application with `sudo ./chimera`. |

Open the local client, set up your server or import its profile under **Servers**, then press **ON**.

Keep device profiles and private keys confidential. The client requires the appropriate local privileges for native network configuration.

## Architecture

![Simplified implementation map showing client and server, core, platform, backend integration and carriers](docs/media/chimera-v130-implementation.svg)

The policy core is kept independent of the VPN backend. The app composes the core with the external AmneziaWG adapter, platform adapters and transport components. The diagram is a simplified source-component view, not a literal runtime dependency graph.

**Architecture references:** [Implementation map](docs/ARCHITECTURE.md) · [Core runtime](chimera-core/coreruntime/README.md) · [Netguard](transport/netguard/README.md) · [PQ module](chimera-core/pq/README.md) · [Original frozen target](docs/FROZEN-TARGET.md) · [Target diagram](docs/media/chimera-andromeda-architecture.svg)

The frozen target also includes longer-term requirements such as multipath, a second backend and full privilege-boundary qualification. These are not presented as completed features of v1.3.0.

## Developer SDK

The project supplies two complementary developer interfaces and a complete source distribution.

| Interface | Description | Resources |
| :--- | :--- | :--- |
| **Go SDK** | 23 reusable modules published as one Go module; excludes the VPN backend and QUIC transport. | [Go package](https://pkg.go.dev/github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk) · [Documentation](tools/go_module/README.md) |
| **Python** | Controls an installed Chimera app, including connection lifecycle and status; does not provide an independent VPN engine. Requires Python 3.9+. | [PyPI](https://pypi.org/project/chimera-morph/) · [Documentation](python/README.md) |
| **Full source and developer kit** | Workspace, app, server, backend integration, build scripts and release tooling. | [Source](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-1.3.0-source.zip) · [Offline kit](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/download/v1.3.0/chimera-1.3.0-developer-kit-linux-amd64.zip) |

**Go**

```sh
go get github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk@latest
```

**Python**

```sh
pip install chimera-morph
```

## Verification and status

![v1.3.0 release verification: 33/33 CI, qualification and release jobs and 13/13 module jobs passed](docs/media/chimera-v130-evidence.svg)

Automated evidence for the **v1.3.0 release commit** [`b169cb6`](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/commit/b169cb66e37bfdd693f9b1f4e792faf74414787d):

[CI](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/runs/53281056339) **3/3** · [Qualification](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/runs/53281054112) **15/15** · [Mac](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/runs/53281054119) **5/5** · [Android](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/runs/53281054153) **7/7** · [Release packaging](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/runs/53287642914) **3/3** · [Module workflow](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/runs/53287646804) **13/13**

| Verified in automated testing | Outstanding validation |
| :--- | :--- |
| Linux client/server tunnel, DNS, recovery, mobility and packet-capture leak checks in isolated networks, with IPv4 and IPv6, and two servers in a row | Windows browsing through a server across the internet |
| Windows installation, update and removal, tunnel adapter, kill switch, crash recovery and network changes; on AMD64 also browsing over IPv4 and IPv6 and tunnel changes through a real server on the same machine | Real mobile or censored networks and long-duration operation |
| Mac app opened from its DMG on Apple and Intel processors: tunnel, kill switch, DNS, IPv6, all transports, network changes, crash recovery, backup server and a packet capture for leaks | The Mac app on a Mac at home and through a server across the internet |
| Android app on emulated phones with Android 11 and 15: tunnel, DNS, IPv6, all transports, network changes, backup server, QR codes read with the camera, always-on VPN, a restart, a crash and a packet capture for leaks | The Android app on a real phone and over a real mobile network |
| Server installation (also from the app over SSH), update, second device, restart and removal, also next to Docker, ufw and firewalld; native AMD64 and ARM64 qualification | Independent security review and code signing |
| Race tests, static analysis, fuzzing and a scan for known reachable vulnerabilities | Broader real-world interoperability |

The v1.3.0 scan found no known reachable vulnerabilities. This is a scoped scan result, not a claim that the software is vulnerability-free. See [project status](docs/PROJECT-STATUS.md), [release qualification](docs/RELEASE-QUALIFICATION.md) and the [release page](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases/tag/v1.3.0).

## Build from source

Requirements: Go **1.27.5**, Python 3 and a shell for the packaging tools.

```sh
go mod download all
python3 -B tools/prepare_awg.py
python3 -B tools/prepare_quic.py
go build -o chimera ./apps/chimera
GOOS=windows go build -o chimera.exe ./apps/chimera
GOOS=darwin go build -o chimera-mac ./apps/chimera
go build -o chimera-server ./apps/chimera/cmd/chimera-server
```

Preparation verifies pinned upstream modules and introduces local workspace replacements. Do not commit generated `go.work` modifications.

For distribution builds, see [tools/ci](tools/ci), including the app, server and extra-resource packaging scripts. Contributor checks are described in [CONTRIBUTING.md](CONTRIBUTING.md).

<details>
<summary><strong>Explore the repository structure</strong></summary>

| Source directory | Purpose |
| :--- | :--- |
| [apps/chimera](apps/chimera) | Client, local UI and server entry point |
| [chimera-core](chimera-core) | Controller, contracts, configuration, Hybrid key renewal, mobility and policy engines |
| [transport](transport) | Carriers, native platform networking and Netguard |
| [integration](integration) | AmneziaWG adapter and configuration compatibility |
| [platform](platform) | Configuration storage and resource monitoring |
| [deploy](deploy) | Windows installation, Mac and Android app files and Linux server deployment |
| [python](python) | `chimera-morph` Python package |
| [tools](tools) | CI, source preparation, boundaries and packaging |
| [docs](docs) | Architecture, status, release gates and engineering history |

</details>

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

Chimera is an experimental open-source project. Independent review and responsible disclosure are welcome. Follow [SECURITY.md](SECURITY.md); do not submit private keys or sensitive logs to public issues.

---

<p align="center">
  <strong>PROJECT CHIMERA · VTM LABS · 2026</strong><br>
  <a href="https://vtmlabs.top">VTM Labs</a> · <a href="https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/issues">Issue tracker</a> · <a href="https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/releases">Releases</a>
</p>
