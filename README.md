# Chimera Morph Andromeda 1.0

**Modular VPN framework | Independent Chimera core | Replaceable backends**

Chimera Morph Andromeda is a modular VPN engineering project designed around an independent Chimera-owned core, native platform adapters, independent carrier and backend contracts, network protection and a post-quantum security architecture. AmneziaWG is the current external backend in the frozen target design, not the owner of Chimera policy. The architecture requires a second backend, wireguard-go, and allows future conforming backends.

## Project status

This is the public repository preparation stage. The repository currently contains documentation and project policies only. Application source, third-party components, executables and installation packages have not been published here. The 1.0 name identifies the intended release, not an available or independently reviewed production release.

## Architecture

The frozen target architecture separates applications and public APIs, the independent Chimera core (control, security, data and diagnostics planes), the Morph / Genome packet shaping layer, native platform adapters, the independent carrier layer, the backend adapter boundary and external backends. BioCore belongs to the data plane. Privilege separation and authenticated IPC are mandatory. Diagnostics are first-class architectural components.

Chimera owns its policy and intelligence; platform adapters perform OS-native operations only; carriers transport opaque encrypted packets; backend adapters translate through independent contracts. External backends retain their applicable licences and are replaceable subject to conformance and capability negotiation.

## Target architecture and intended 1.0 subset

The target platforms are Linux and Windows. All five carriers belong to the architecture: direct UDP, QUIC, HTTP/3, multipath and TCP/TLS. The intended initial 1.0 subset is Linux, tested carriers and mandatory post-quantum (PQ) protection at connection time. This is a release objective, not a claim that the subset or the complete architecture has been qualified. Windows remains part of the target architecture; its qualification is separate.

The [architecture overview](docs/ARCHITECTURE.md) records the frozen boundaries and rules. Architectural changes require explicit approval.

## Documentation

- [Architecture overview](docs/ARCHITECTURE.md)
- [Project status](docs/PROJECT-STATUS.md)
- [Dependency policy](docs/DEPENDENCIES.md)
- [Release policy](docs/RELEASE-POLICY.md)
- [Contribution guidelines](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [Third-party notices](THIRD-PARTY-NOTICES.md)

## Licence

The repository's existing [Apache License 2.0](LICENSE) is intended for eligible original Chimera contributions. Third-party components retain their applicable licences and notices. No claim is made that all development components are eligible for relicensing. See the third-party notices before distributing any future source release.

No affiliation with or endorsement by upstream projects is implied.
