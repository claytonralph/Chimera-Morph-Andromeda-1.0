# Frozen architecture overview

This document describes the frozen target design shown in the Project Chimera Hard Architecture diagram. It is an architectural description, not a runtime integration map or proof of implementation. The design calls for refactoring around the existing code, not rewriting the system.

## Applications and public API

The target includes a Windows client, Linux server, CLI / tools and controller API. Configuration, state and updates encompass the configuration store, state / diagnostics bundles and signed updates.

## Independent Chimera core

All Chimera intelligence remains backend-neutral. The core owns policy; adapters do not.

| Plane | Architectural components |
| --- | --- |
| Control | Controller, Transport Control, Mobility, Recovery Engine, Configuration, Peer State |
| Security | PQ Engine, PQ Lifecycle, Netguard Policy, Peer Auth, Secrets, Policy Checks |
| Data | Dataplane, BioCore |
| Diagnostics | Events, Counters, Field Debug Bundle, Health / Status Model |

Independent contracts and APIs define the boundaries between components. The Chimera-owned Morph / Genome packet shaping layer is a distinct architectural component, with Morph, Genome, Padding, Junk Packets and Header Shaping identified in the target design. It does not own backend-specific policy. These names describe architectural scope only, not implementation details or supported features.

## Platform adapters

| Platform | OS-native responsibilities in the target design |
| --- | --- |
| Linux | TUN, nftables, routing, DNS, namespaces, systemd |
| Windows | Wintun, WFP, routing, DNS, DPAPI, services |

Platform adapters perform OS-native operations only; they do not own Chimera policy.

## Privilege boundary

The target separates the privileged network coordinator (interfaces, routes, firewall and DNS), authenticated IPC, worker supervisor and restricted unprivileged workers. Workers use authorised resources. The diagram identifies Unix sockets with SO_PEERCRED on Linux and named pipes with strict ACLs on Windows. These are design requirements, not claims of verified enforcement.

## Independent carrier layer

The five architectural carriers are direct UDP, QUIC, HTTP/3, multipath and TCP/TLS. Carriers transport opaque encrypted packets. All five remain part of the target architecture even if 1.0 ships with a tested subset.

## Backend adapter boundary

Backend adapters translate to backend-specific operations without owning Chimera policy. The target identifies a backend contract, capability negotiation, event bridge and conformance test suite. Capability negotiation must be proven against at least two backends; the behavioural contract applies to every backend.

| External backend | Role in the frozen target design |
| --- | --- |
| AmneziaWG fork | Current external backend |
| wireguard-go | Required second backend |
| Kernel WireGuard | Later backend |
| Future backend | Must pass conformance |

External backends remain replaceable and retain their own applicable licensing. Their inclusion in this table does not mean they are bundled, qualified or available in this repository.

## Frozen architecture rules

1. The core must remain independent of WireGuard and AmneziaWG.
2. All five carriers are part of Chimera.
3. Privilege separation is mandatory.
4. Backend capability negotiation is mandatory.
5. Diagnostics are first-class architecture.
6. Architecture changes require explicit approval.

## Intended 1.0 release subset

The diagram specifies Linux, tested carriers and PQ at connection time as the intended 1.0 subset. The release objective is Apache 2.0 for eligible original Chimera components, without overriding external licensing. The target architecture is broader than the initial release subset. Neither inclusion in the diagram nor a successful build proves operational readiness, security or distribution rights.
