# PROJECT CHIMERA 1.0.0 — R24 release engineering

**Status: build-complete release candidate; native qualification and signing pending.**

Uploaded R24 input SHA-256: `e1d60261d001c76b058a09d87ae75f09c4b236c00e106144c06d1c4af1e9ea39`. All eight supplied package checksums passed.
Local consolidated release commit: `a9352f0ac4ee2a5702bf62906d6e153d76e0d3c9`; tree `381f7234da16b5abf07ca643b7997e4d13e7d97b`.
The 794 Go files are byte-identical to the uploaded R24 source, and the 794-entry licence/hash map matches. No security gate, protocol implementation or cryptographic logic was removed or relaxed. The 11 release-engineering file changes address multi-package output, Windows architecture detection and driver selection, scratch-root host-package side effects, package inventory fail-closed behavior, release assets, CI package checking, and documentation. No GitHub compute or publication was used during this local qualification batch.

## Local qualification

- Downloaded and verified all pinned dependencies, including the original AmneziaWG and quic-go modules before preparing the build hooks. Go 1.27.3. All six binaries were freshly built from R24 and packaged: Windows app amd64/arm64, Linux app amd64/arm64, Linux server amd64/arm64.
- All nine primary archives passed integrity tests. All six platform binaries passed target-architecture and inner-checksum verification; installer payloads match the committed source. Linux amd64 application and server print version 1.0.0.
- Go vet and tagged vet: PASS for 57 Linux and 56 Windows packages. Staticcheck: PASS for Linux and Windows. Format, fuzz target inventory, 58 desktop UI fixture tests, 12 Python tooling tests, core boundary check and server setup scratch-root checks: PASS. The scratch-root setup check initially attempted host apt installation; the correction was locally retested successfully.
- Full Linux race test invocation: 54 of 57 packages passed, three failed due to environment limitations (24 top-level tests reported failed across the packages). Server Unix datagram sockets, AWG socket/netlink setup, and native address inventory returned operation-not-permitted; an independent `ip -j address show dev lo` confirmed the netlink restriction. Do not waive these tests; run them on GitHub/native hosts.
- Local fuzz smoke: 28/28 targets passed at 1 second per target. This does not substitute for the 15-second CI fuzz gate.
- SDK: 26 modules, 45 packages listed and compiled from the extracted SDK. Internal `chimera.dev` module paths are supplied as a local workspace; no remote registry publication was performed.
- Developer kit: 38 pinned module ZIPs, Linux AMD64 Go binary and Go source archives, complete source and SDK. Fresh extraction with `GOPROXY=off` downloaded from the included cache, verified, prepared both upstream modules and rebuilt the Linux AMD64 application. Its version and normalised Go build metadata match the release binary. The binary is **not byte-reproducible** across fresh preparation runs because the original R24 scripts embed randomly named replacement directories in Go build metadata (the comparison logs retain both attempts). No claim of bit-for-bit reproducibility is made.

## Mandatory outstanding checks

Run GitHub CI after pushing the source, native Windows installer and app checks (both architectures where supported), Linux native TUN/VPN end-to-end testing, and the full race and fuzz gates. Physical/VM ARM64 execution is not performed here. The supplied Windows installer is a UAC-elevated CMD/PowerShell installer, with a web UI for the app; no standalone graphical MSI or EXE installer wizard has been created. Wintun is fetched at installation using the R24 pinned SHA-256. No authenticode signing, detached release signatures, public GitHub publish, external registry publishing or independent security certification was performed. The source retains the supplied Apache-2.0 distribution scope and the seven MIT-derived Go files, plus upstream notices; rights representations are those in the supplied R24 documentation, not a new independent legal clearance.

The corrected release workflow builds source, SDK and developer kit as well as binary packages and creates a draft on a matching version tag. Publish only after mandatory gates are cleared.

This record describes the local build batch before public source publication. The public repository also contains documentation, graphics and repository templates added after that batch. The original archives remain byte-identical to this batch. The live source includes subsequent CI, source packaging and native qualification corrections. See [R24 runner findings](R24-RUNNER-FINDINGS.md); this record describes only the original local build batch.
