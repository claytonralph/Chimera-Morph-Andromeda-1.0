# Project Chimera — licence scope

**Apache License 2.0** applies to all Chimera source in this tree (`LICENSE`), with the seven exceptions below.

## Authorship

On 14 December 2026 the project owner confirmed that they wrote all of the Chimera source in this repository, apart from WireGuard and AmneziaWG code. On that basis (18 December 2026):

- Every Go file carries `SPDX-License-Identifier: Apache-2.0`, except the seven below. On 18 December 2026 this included 148 files that previously carried an MIT header (Morph/BioCore, PQ, QUIC bridge and others written by the owner) and 1,071 files that previously had no header.
- 7 Go files stay **MIT**, because their own comments record that they contain code derived from wireguard-go or amneziawg-go. They are listed in `NOTICE` and carry the WireGuard attribution. MIT is compatible with distribution inside an Apache 2.0 project.
- `GO-SOURCE-LICENCE-MAP.csv` lists every Go file, its header before this change, its licence now, and its SHA-256.

Non-Go files written for the project (HTML/JS, Python and shell tooling, PowerShell, documentation) are covered by the root `LICENSE`.

## Not part of the Apache grant

- The AmneziaWG Go module used by `integration/awg` is MIT, under its own `LICENSE`. `tools/prepare_awg.py` copies it out of the Go module cache and adds Chimera's hooks at build time; it is not part of this repository.
- The quic-go module used by `transport/quicbridge` is MIT, under its own `LICENSE`. `tools/prepare_quic.py` copies it out of the Go module cache and adds Chimera's hooks at build time; it is not part of this repository.
- Go module dependencies (golang.org/x/*, quic-go, utls, brotli, klauspost/compress, wintun) keep their own BSD/MIT/Apache licences; THIRD-PARTY-NOTICES.md lists each one.
- `third_party/licenses/` holds authentic licence copies for modules whose source publishes none (Wintun's Go bindings); they keep their own licences.
- The prebuilt Wintun driver downloaded by the Windows installer has its own redistribution licence.
- `amneziawg-tools` (GPLv2) is not used or bundled.

## Separation

No Chimera Core, transport or platform module imports WireGuard or AmneziaWG code; that includes the post-quantum key renewal in `chimera-core/pq`, which uses only the Go standard library. Only the adapter `integration/awg`, and the desktop app and server that compose it, depend on a backend. `TestIndependentTreesNeverImportBackends` and `tools/core_boundary.py` (run by `tools/ci/check.sh`, including files excluded by build tags) enforce this.

Earlier review ledgers were removed from the tree in December 2026 and remain in the git history; `GO-SOURCE-LICENCE-MAP.csv` covers the current tree.
