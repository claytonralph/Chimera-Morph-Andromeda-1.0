# Chimera 1.0: separation, wiring and debug audit (11 Dec 2026)

Baseline: `1.0.0-rc.10.19` full source plus the typed-profile SDK. This patch adds one new Core module (`chimera-core/coreruntime`). It changes one Core file and extends the plain WireGuard adapter. Nothing in `integration/awg`, `apps/` or the prepared AmneziaWG backend was modified.

## 1. How this was checked

- **Toolchain.** Go 1.25.1, offline. The workspace's `go 1.27.3` directives were lowered for the local build only, and `GOEXPERIMENT=jsonv2` was set for `encoding/json/jsontext`.
- **Dependencies.** `golang.org/x/sys` came from the Go distribution's own vendored copy (v0.33). `quic-go` and `amneziawg-go` were not available offline. Because of that, `transport/quicbridge`, `integration/awg`, `apps/chimera` and `apps/chimera/offline` (17 packages) could not be compiled here.
- **Coverage.** 86 packages were built, plus the new module and the WireGuard adapter.
- **Results:**
  - `go vet` is clean on Linux and Windows. The one Windows exception is `coordinatoripc`, which needs `x/sys/windows/svc`.
  - `go test` passes everywhere.
  - `go test -race` passes on all Core, PQ, netguard and tlsbridge packages.
- **Upstream WireGuard composition.** This code was type-checked against an API-shaped stub of `golang.zx2c4.com/wireguard`. Re-run it against the pinned module cache before merging.

## 2. Separation from WireGuard and AmneziaWG

| Check | Result |
| --- | --- |
| Imports from `chimera-core`, `transport`, `platform` and `chimera-pqlifecycle` (all build tags, tests included) | **Pass.** No import of WireGuard, AmneziaWG, zx2c4, wintun, gvisor or either adapter. |
| `go.mod` requirements of those trees | **Pass.** |
| The independence check is enforced automatically | **New:** `coreruntime/TestIndependentTreesNeverImportBackends` |
| Chimera features run without AmneziaWG | **Previously failed. Now passes via `coreruntime`.** Before this patch, every runtime engine (Dataplane, Morph, Genome, Mobility, TransportControl, PeerState, Netguard, Multipath, QUIC, TLS) was reachable only through `integration/awg`. The packet-level features also depended on Chimera callback hooks patched into the prepared AmneziaWG fork (`device/device.go`: `SetChimeraPaddingSelector`, `SetChimeraEvidenceCallbacks`, `SetChimeraTransportCallbacks`, and others). The plain WireGuard adapter imported only `contracts`, and `go.work` did not even list it. |
| The application can select a backend | **Fails (not changed).** `apps/chimera` imports `awgadapter` directly. |

Core is clean at the import level. The coupling was at the product level: the only way to *activate* Chimera was the patched AmneziaWG fork. `coreruntime` moves activation onto the neutral contracts. The plain WireGuard backend now gets the same features without any hook inside WireGuard (`upstream.NewChimera`).

## 3. Apache 2.0 readiness

An Apache 2.0 release of a mixed tree is workable: Apache-2.0 original files and MIT files that keep their notices. These items still block it, and they are decisions for the owner, not code changes:

1. **Rights review is open.** `RIGHTS-REVIEW-SIGNOFF.md` still has 5 of 7 items open.
2. **`SOURCE-REVIEW-29.csv` is stale.** 11 of its 29 paths no longer exist; they were relocated by A0.03 (for example `configengine/uapipolicy/*` and `awgpolicy/preflight.go`). The review must follow those files to their new locations.
3. **MIT attribution gaps.** Some MIT-marked files describe themselves as factored from inherited WireGuard receive-loop code but carry no copyright line. Examples: `dataplaneengine/packetpolicy/bounds.go` and `dataplaneengine/sendpolicy`. If they derive from wireguard-go, MIT requires keeping "Copyright (C) 2017-20xx WireGuard LLC" in each file. `wfpguard` does this correctly.
4. **Unmarked files.** 935 Go files outside `integration/` have no SPDX header, including 354 in `chimera-core`. `NOTICE` and `LICENSE-SCOPE.md` correctly state that a missing header grants nothing.
5. **New files in this patch.** All of them are marked `Apache-2.0`, "pending rights review", matching project practice.

## 4. Why modules were "sitting there"

There were three separate causes.

**A. The ordinary product path refuses every Chimera engine (by design, not changed).** `configengine/ordinarypolicy`:

- `ValidateForeground` (Linux) and `ValidateGateway` (server) reject `AdvancedExecution`, meaning Morph, Genome, Timing, Evolution, TransportControl and Safety.
- `ValidatePrivateIPv4` (Windows) also rejects `AdvisoryEngines` (Observer, Survival, Memory, Mobility).
- `apps/chimera/ordinary_windows_policy.go` forces these off.

The shipped ordinary kit therefore runs with **zero** Chimera features. Lifting this gate is an owner decision. It needs native Linux and Windows qualification, which was not possible here.

**B. Packages with no caller.** `xref` analysis, non-test importers:

| Package | Status after this patch |
| --- | --- |
| `genomeengine` (root) | **Wired.** Features publish Genome policy through it. |
| `morphengine` (root) | **Wired.** `PublishBundle`, `Stages` and `AssessTransportHealth`. |
| `transportcontrol.ArbitrateRetry` | **Wired.** Mobility retry ordering. |
| `mobilityengine` validators: `ValidatePortSchedule`, `ValidateIPSchedule`, `ValidateEndpointFailover`, `ValidateVerifiedIPFailover`, `ValidatePortHopStart`, `ValidateEndpointSelectionIndex` | **Wired.** |
| `mobilityruntime` selection: `SelectScheduledPort`, `SelectScheduledIP`, `SelectAutomaticEndpointFailover`, `HomeFallbackIndex`, `SchedulerState` verified-IP | **Wired.** Port hopping (CH-F01), IP hopping (CH-F02) and failover (CH-F03) previously had config validation but **no executor anywhere in the tree**. |
| `trafficguard.SendErrorLogLimiter` | **Wired.** Mobility actuation diagnostics. |
| `packetpolicy`, `trafficguard` admission, `replaywindow`, `sessionindex`, `handshakepolicy` | **Kept as backend SDK.** They only make sense inside a backend's packet and handshake loop. Activating them in WireGuard or AmneziaWG would put Chimera policy into the backend, which breaks the A0 golden rule. `Inventory()` reports them as `backend-hook-sdk`. |
| `platform/wfpguard` (Windows WFP kill switch) | **Not wired.** It is process-scoped and not crash-persistent (Batch 29). Today the Windows path uses `powershell.exe` (`transport/platform/network_windows.go`). Wiring it needs native Windows tests. |
| `releasetransaction` | Not wired; there is no updater. |

**C. Activation-chain bug (fixed).** `profile.EngineConfiguration` set Observer and Survival but never set the Fusion (V9.3.2) and Cognitive (V9.4) stages. `morphengine.Stages` requires both for Survival, so Survival, Memory, Genome-stage, Experiments, Recovery, Safety, Preflight and Research could never report active. Fixed in `configengine/profile/engine_configuration.go`, with a regression test in `coreruntime`.

## 5. What was added

- **`chimera-core/coreruntime`** (new, Apache-2.0, 20 tests, race-clean):
  - `Features`, `Full()`, `FromProfile()`, `DeviceConfig()`: every engine switched on with validated prerequisites.
  - `TunnelInterposer`: the Chimera dataplane on the plaintext side of any `contracts.TunnelPacketPort` backend.
  - `MobilityController`: port and IP hopping, failover, verified-IP failover and home fallback, executed through `contracts.PeerManager`. Each move is confirmed by a fresh authenticated handshake; a scheduled hop is rolled back after 15 s if no handshake arrives. Failover modes never roll back to a dead path.
  - `Inventory()`: a per-module activation report.
- **`integration/wireguard`:**
  - `NewWithPeers` and `PeerSession`: the plain WireGuard backend can now advertise `CapabilityPeers` truthfully, and passes contract conformance.
  - `peerconfig.ComposePeerUpdate` and `ComposePeerRemoval`: `update_only=true` UAPI that never creates peers or touches keys.
  - `upstream.NewWithPeerControl` and `upstream.NewChimera`: unmodified wireguard-go with every Chimera feature active.
  - An integration test that drives Chimera mobility through the adapter.
- **`go.work`** now includes `chimera-core/coreruntime` and `integration/wireguard`.

## 6. Remaining work for a working 1.0

1. **Wire `coreruntime` into the application host.** In `apps/chimera`, select the backend through `contracts` instead of importing `awgadapter`; build `upstream.NewChimera` or the AWG adapter; then run `MobilityController.Tick` once per second and report `Inventory()` in diagnostics. This requires compiling `apps/` with the full module cache.
2. **Decide on the ordinary-policy gate (§4A)** and re-qualify Linux and Windows with the engines on.
3. **Give the AWG adapter `PeerManager`** (UAPI `update_only` endpoint set). Then mobility uses the same controller on both backends, and the Chimera hooks in the prepared AmneziaWG fork can be retired in favour of `TunnelInterposer`.
4. **Outer padding** needs `CapabilityNativeMorph` or a Chimera carrier with framing. The plaintext interposer cannot pad ciphertext.
5. **Finish §3 rights items** before any public Apache 2.0 tag.

## 10. Round 5 (14 Dec): debug of R4 PROFILE MANAGEMENT, remembered servers, padded TLS

Base: `CHIMERA-1.0-R4-PROFILE-MANAGEMENT-FULL-SOURCE-PRIVATE.zip` (my r4 plus the new Home/Servers/Settings app, named servers, encrypted server backup and the Windows maintenance tool). Engines and defaults were unchanged in that upload.

### Debug result
- Before changes: `go vet` clean on Linux and Windows, 99/99 test packages, race detector clean on all 99, all UI tests and the maintenance tool tests pass. The encrypted backup format (PBKDF2-SHA256 600 000 rounds, random salt and IV, AES-256-GCM with the header authenticated) and the Wintun download check are sound.
- Broken against the product goal: nothing was remembered between launches, so each restart needed restore file + password + select + ON.
- Hardening gap: the local API checked `Origin` only on POST. PUT and DELETE now need it too (the bearer token was already required).

### Fixed / wired
- **Remembered servers (one-button startup).** New `/api/servers` (GET/PUT/DELETE, token + Origin). The named-server list is kept per user at `UserConfigDir/Chimera/servers.dat`:
  - Windows: sealed with DPAPI for the current user (with a Chimera-specific entropy) before it is written.
  - Linux/other: owner-only file (0600 in a 0700 folder).
  - Read back through `winsecret.ReadPrivateFile`, which rejects non-regular files, group/world-readable files on Unix and unsafe ACLs on Windows. This wires `winsecret` into the desktop app.
  - Same validation rules as the encrypted backup (1–80 character unique names, at most 20 servers, 1 MiB per profile); invalid or tampered files are refused, never half-loaded.
  - The page loads the list at start-up and selects the last server, so the home screen says "Ready. Press ON to connect." Adding, updating, removing, selecting or restoring a server saves it. A successful connection with an unsaved profile stores it as "My server". Loading never overwrites a draft the user already started.
  - The password-protected `.chimera-servers` file stays, relabelled as the way to back up or move servers to another computer.
- **Padded TLS carrier (`tlsbridge.DialPadded/AcceptPadded` were never used).** Padding now lives inside the normal TLS session, so the existing batching relay, idle handling and generation fencing work unchanged:
  - Each packet is zero-padded up to the next 256-byte boundary (never above the 4 096-byte packet limit). The receiver checks every padding byte is zero.
  - Server admission still runs before the padded mode handshake (the original padded handshake skipped it).
  - New profile key `CarrierPadding = on|off` (TLS carrier only; both ends must match; a mismatch fails the handshake, no fallback). Also available as `padding` in controller carrier plans and rendered into client profiles.
  - It is opt-in rather than default-on because a TLS server that has not been upgraded would refuse padded clients.

### Verification
- Full workspace with Go 1.27.3: `go vet` clean on Linux and Windows; 99/99 test packages; race detector clean on changed packages; UI tests 10 + 5 + 47 + 24 pass (7 new remembered-server tests); maintenance tool tests pass.
- New Go tests: server store round trip and file modes, empty list removes the file, 11 invalid collections rejected, token and Origin enforced, tampered and world-readable files refused; padded TLS exact relay both ways for 8 packet sizes, mode mismatch never falls back, padding arithmetic, wire-byte check showing 20 one-byte packets cost over 20×256 bytes padded and less unpadded; AWG TLS client with `CarrierPadding = on` relays through a padded server and is refused by a legacy server.
- Live namespace run, plain profiles both sides: 50/50 and 20/20 (1 300-byte) pings, 0% loss; all engines running.

### Still not wired, and why
- **Windows WFP kill switch, local lockdown (`winstartup`), Windows network plan and restricted worker launch.** The ordinary desktop is a split tunnel; a kill switch only means something with a full-tunnel Windows mode, which needs elevation, routing and DNS ownership and must be tested on real Windows. The package itself says it must not be presented as protection yet.
- **Updater (`releasetransaction`).** Needs a signing key and a release feed.
- **Backend-internal replacements** (`packetpolicy`, `replaywindow`, `sessionindex`, `handshakepolicy`, the 11 `transportcontrol` timer plans). Activating them means replacing WireGuard's own replay, index and timer code inside the device. That is security-critical and gains nothing while upstream does it correctly.
- **Netguard PQ kernel plans, multipath fencing/durable relays.** Protected/full-tunnel and multi-host features; need a native Linux host with nftables and several machines.
- Alternate entry points that duplicate wired ones (unpinned MASQUE listeners, `RunClient`, legacy wrapper helpers) remain as library API.

## 11. Round 6 (18 Dec): R5 DEBUG full debug, mobility on by default, feature list, Apache relabel

Base: `CHIMERA-1.0-R5-DEBUG-FULL-SOURCE-PRIVATE.zip` (R5 plus hardened server store, store locking and UI lifecycle fixes; 16 files changed, engines unchanged).

### Full debug (whole workspace, Go 1.27.3)
- `go vet` clean on Linux and Windows for all 106 packages; 99/99 test packages pass **with the race detector**; UI tests 10 + 5 + 58 + 24 pass; Windows maintenance tool and the build-system Python tests pass.
- **WireGuard backend module now builds and tests for real.** The official `wireguard-go` at the pinned commit `2631ce99a06f` was fetched from GitHub and the `integration/wireguard/upstream` module vetted on Linux and Windows and race-tested. All tests pass except two encrypted round-trip tests that fail only in this sandbox: upstream `wireguard-go` reports listen port 0 when IPv6 is unavailable (the IPv6 listen failure overwrites the IPv4 port in `conn/bind_std.go`). The AmneziaWG fork already carries the fix; the upstream module is deliberately unpatched. Not a Chimera bug.
- **Real desktop app, live:** the built `chimera` binary in a network namespace, driven through its own local API exactly as the page does: save server → remembered on disk (0600 in 0700) → ON → 50/50 and 20/20 (1 300-byte) pings, 0% loss, all engines running → OFF → tunnel gone → app restarted → server still remembered and selected.

### Fixed / wired
- **Mobility now on by default.** With every engine on, a peer that lists spare servers in `EndpointPool` gets handshake-confirmed failover automatically (no `ChimeraMobilityMode` needed). Before, such a profile was rejected ("EndpointPool requires ChimeraMobilityMode"). Explicit modes and `ChimeraMobilityMode = off` behave as before. Live test: primary endpoint dead, spare endpoint in the pool, no mobility settings → failover switched once and confirmed, 60/60 pings answered.
- **Honest module status.** Mobility with a single endpoint was reported as "needs-backend-capability"; it is now "standby" (on, nothing to switch to). The send-error limiter follows it.
- **Features list in the app.** Settings → Features shows every module and what it is doing in the current connection ("On", "On, standby", "Ready, starts when used", "Built into the backend", "Off"), with "N of M running now". Built with text only (no HTML injection path).

### Apache 2.0
- Owner confirmed authorship of everything except WireGuard and AmneziaWG. 1,570 Go files now carry `SPDX-License-Identifier: Apache-2.0` (148 changed from MIT, 1,071 previously unmarked); stale "rights review pending" comments were removed from them.
- 10 files stay MIT because their own comments record WireGuard/AmneziaWG-derived code: the 5 WFP kill-switch files, the receive-loop datagram bounds, and 4 UAPI parsing/staging files. They carry the WireGuard credit and are listed in `NOTICE`.
- New `NOTICE`, rewritten `LICENSE-SCOPE.md`, new `GO-SOURCE-LICENCE-MAP.csv` (every Go file, before/after header, SHA-256), and an entry in `RIGHTS-REVIEW-SIGNOFF.md`. `NOTICE` says "The Chimera Authors": put your legal name there before publishing.
- Separation re-verified: no Core, transport, platform or PQ-lifecycle package imports WireGuard or AmneziaWG on Linux or Windows.

### Still not wired, and why (unchanged)
- Windows full-tunnel mode with WFP kill switch, startup lockdown and restricted worker: needs native Windows and elevation testing.
- Updater: needs a signing key and a release feed.
- Plain-WireGuard backend (`integration/wireguard`) as a selectable app backend: works and tests pass, but the app ships one backend (AmneziaWG); adding a selector is a product decision.
- Backend-internal replacements (replay window, session index, handshake timers, packet bounds): would replace WireGuard's own security code with no gain.

## 12. Round 7 (18 Dec): code clean-up to a zero-warning baseline

Goal: the source is clean on paper, so every remaining warning is a real decision rather than noise.

### Tools and result
- **staticcheck 2026.2.2** (built offline from the official sources) now reports **0 findings on Linux and 0 on Windows** across all 106 workspace packages, the WireGuard upstream module and the Windows maintenance tool. Started at 180 findings. The checks used are recorded in the new `staticcheck.conf`.
- **gofmt:** 0 unformatted files (74 before).
- **go vet:** clean on Linux, Windows and the non-Linux/Windows fallback build of the AWG adapter (that last one was broken before and is now fixed).
- **Tests:** 99/99 packages under the race detector, 97 UI tests, maintenance tool, build-system Python tests, WireGuard module tests. Live: real desktop app saved a server, ON, 50/50 pings, OFF; 19 modules active, 2 on standby (mobility, single endpoint), 12 ready on demand, 5 built into the backend.

### What changed
- **Dead code removed (19 declarations):** old wrappers left behind by earlier refactors that nothing called any more, e.g. legacy `configureNetwork` (all three platforms), `carrierConnector`, `parseConfigWithLocalDefaults`, `validateApplicationProfile`, an unpinned `masqueConnect`, `executeLinuxIP`, unused WFP constants. Behaviour is unchanged.
- **Platform-only helpers moved next to their only caller** (`rebindAfterRoam` → Linux file, `errPacketSequence` → Windows file, the native nftables lab → a Linux test file, Windows observation watch inlined), so neither platform build carries unused code.
- **Real correctness fixes:** a benchmark whose result was thrown away (the compiler could skip the work), a mis-typed constant group in BioCore V74, a stray `16<<8|0`, an empty test branch, an unused import in the non-Linux build, a dead test field.
- **Idempotency tests made explicit:** tests that call `cleanup()` twice now name both results, so the intent is visible instead of looking like a copy-paste bug.
- **Deprecated Windows calls replaced:** `GetCurrentProcess`/`GetCurrentThread`/`OpenCurrentProcessToken` → `CurrentProcess`/`CurrentThread`/`OpenProcessToken(..., TOKEN_QUERY)`; same handles and access.
- **Style:** 22 numeric HTTP codes → named constants, two error variables renamed to `errFoo`, redundant declarations simplified.
- **Kept on purpose, with an explicit `//lint:ignore` and a reason:** two lock barriers (wait for in-flight holders), the accept loop's `Temporary()` retry (same rule as net/http, covered by a test), and 11 test files that pass nil contexts to prove they are rejected.
- **Licence consistency:** 42 files still said "no new public licence grant intended" and about 20 more carried "rights remain open / authorship unverified" notes from the old review. Those contradicted the Apache headers and are gone from Apache files; the 10 MIT files keep their WireGuard notes. SPDX lines are now separated from package doc comments in every file. `GO-SOURCE-LICENCE-MAP.csv` refreshed (1,581 files: 1,571 Apache-2.0, 10 MIT).

### Still open (decisions, not defects)
- Windows full-tunnel + WFP kill switch, updater signing, plain-WireGuard backend selector — as in section 11.
- 187 exported functions are not called inside this workspace. They are the public SDK surface of the Core and transport modules (documented in `SDK-AND-EXTENSION-GUIDE.md` and the API baselines) and are kept as API.
- `integration/awg/configcompat/awgpolicy/preflight.go` implements AmneziaWG's own parameter-safety rules; it is labelled Apache on the owner's word. If any of it was copied from amneziawg-go rather than written fresh, switch it to MIT like the other four UAPI files.

## 13. Round 8 (18 Dec): continuous integration and fuzzing

### One quality gate, locally and in CI
- New `tools/ci/check.sh` runs every check with one command (or selected steps): gofmt, fuzz-list completeness, `go vet` and staticcheck for the Linux and Windows builds (per-OS package lists; 106 Linux, 102 Windows), race-enabled tests, the plain-WireGuard adapter module, the Windows maintenance tool, desktop page tests, build-tooling tests and all fuzz targets.
- New `.github/workflows/ci.yml` (push to `main`, pull requests, manual): a Linux job (format, vet, staticcheck, race tests, WireGuard module, maintenance, UI, tooling), a Windows job (vet, tests, maintenance, UI) and a fuzz job (every target, 15 s each, crashing inputs kept as an artifact). Each job prepares the AmneziaWG backend with the existing verified `tools/prepare_awg.py`. Actions are pinned by commit (checkout v4.2.2, setup-go v6, upload-artifact v4.6.2; hashes checked against the official repositories).
- `CONTRIBUTING.md` documents the gate and the rule that every new outside-input parser gets a fuzz test.
- The whole gate passed locally (the two IPv6-dependent WireGuard round trips skipped only because this sandbox has no IPv6; GitHub runners do).

### Fuzzing
- 51 fuzz targets now (35 existing, 16 new), listed in `tools/ci/fuzz-targets.txt`; CI fails if a `Fuzz` test is missing from the list.
- New targets cover the inputs that were not fuzzed: the profile parser (determinism and feature-rule validity of anything accepted), UAPI SET framing, padded TLS frames, the saved-server file (accepted collections must validate and round-trip), local API connection requests, desktop settings and preference files, protected-service observations, the privileged coordinator request decoder (accepted requests must re-encode byte-for-byte), external profile frames, bounded record and packet readers, device handshake status, auxiliary ports, multipath fence grants, service metadata and endurance samples.
- Each new target ran 35–45 s locally (between 30 000 and 3.4 million inputs each); every existing target ran again. All pass.

### Bugs found and fixed
- **UAPI SET lines accepted control bytes** (NUL, stray CR, escape sequences). The device parser would still have rejected them later, but the framing layer now refuses any control byte, with a regression test. (File stays MIT, WireGuard-derived.)
- **TLS frame readers trusted the caller's buffer size.** The padded reader could report more bytes than it copied into a short buffer, and the legacy reader could panic on one. Public entry points already passed full-size buffers, so this was not reachable from the network today, but both readers now return `ErrPacketSize` instead. The padded body reader was split out (`readPaddedBody`) so it can be fuzzed without a TLS connection.

## 14. Round 9 (18 Dec): one-command server setup

### What was added
- **`deploy/linux/chimera-setup.sh`**: `sudo bash chimera-setup.sh` on a fresh VPS does everything:
  1. checks the host (and installs nftables with apt/dnf if missing);
  2. finds the public IPv4 (asking ipify once only when the VPS sits behind 1:1 NAT) and IPv6;
  3. gets the binary (verified against `SHA256SUMS.txt` in the package, `--binary`, or built from a source checkout);
  4. creates server and first-device keys and the server configuration (all engines on) and validates it with `chimera-server --check`;
  5. opens UDP 51820 plus spare ports 443 and 8443, which an nftables table `inet chimera_setup` redirects to 51820. The unit drop-in loads the table at service start and removes it at stop. ufw and firewalld are handled when active; a spare port already used by another service is skipped;
  6. installs, enables and starts `chimera-server` and waits for it to be active;
  7. prints the device profile (QR code with `qrencode`), saved 0600 in `/etc/chimera/clients/`.
- Other commands: `add-client NAME` (next free address, uses the existing `ordinary-add`, `--check` before swapping, restart with automatic rollback), `show-client NAME`, `status`, `uninstall [--purge]`.
- **Failover with nothing to set up.** The printed profile carries `EndpointPool` = the spare ports on the same IP, plus the IPv6 address and its spare ports when the server has IPv6. With round 6's default, the app fails over automatically. A DNS-name `--endpoint` gets no pool, because `EndpointPool` needs a literal IP endpoint.
- **`tools/ci/package-server.sh OUT [amd64|arm64]`** builds the VPS package (binary, setup script, unit, README, LICENSE, NOTICE, SHA256SUMS) as a `.tar.gz` with its checksum.
- **`docs/SERVER-SETUP.md`** user guide; README gained a two-step quick start; README licensing paragraph updated to the Apache 2.0 state.
- **Tests:** `tools/ci/test-server-setup.sh` runs the whole script against a scratch root (install, profile and file modes, pool contents, nft syntax, server and client profiles through the real parser, add-client, duplicate and invalid names, repeat-install guard, uninstall keeps keys, purge removes everything, DNS-name endpoint). It is now the `setup` step of `tools/ci/check.sh` and the Linux CI job, together with shellcheck of every CI and setup script.

### Verification
- shellcheck clean; setup test passes; amd64 and arm64 packages build; installing from the unpacked package verifies the binary and refuses a tampered one.
- **Live:** the generated server configuration plus its nftables rules ran in a network namespace; the real desktop app connected with the generated profile: 25/25 pings. With the primary endpoint dead, the app switched to the spare port 443 through the nftables redirect, confirmed by handshake: 25/25 pings. A second device added with `add-client` connected: 20/20.
- **Bug found while testing and fixed:** on a server without IPv6, the address lookup aborted the script silently (pipefail on a failed `ip -6 route get`).

### Not tested here
- A real systemd start, ufw and firewalld paths, and `apt`/`dnf` nftables installation. This sandbox has no systemd. The service unit is the existing one; the drop-in only adds the nft load and unload. First run on a real VPS should confirm them.

## 15. Round 10 (18 Dec): full tunnel and kill switch

The full-tunnel owners already existed (server gateway with NAT and DNS relay; Linux netguard; Windows firewall lockdown) but were not reachable from a one-button setup. This round connects them end to end.

- **Server (setup script):** full tunnel is the default; `--split-tunnel` keeps the old behaviour. The drop-in starts `chimera-server --gateway <egress>` (egress from the default route, or `CHIMERA_EGRESS`), allows forwarding (`ProtectKernelTunables=false`) and deletes a stale `inet chimera_ordinary_gateway` table before each start, so a crashed server restarts. The client profile gets `DNS = 10.203.71.1` and `AllowedIPs = 0.0.0.0/0`; IPv6 spares are left out because the full tunnel carries IPv4 only. `add-client` and `status` follow the saved mode.
- **Admission (`ordinarypolicy`):** `ValidateForeground` and `ValidatePrivateIPv4` admit a full-tunnel profile through the new `ValidateFullTunnel`: one peer, routes exactly `0.0.0.0/0`, VPN DNS required, direct transport, literal unicast IPv4 endpoint outside the tunnel network, private tunnel address. `ConfirmStartup` now accepts full tunnel only together with a kill switch.
- **Kill switch keeps failover:** spare endpoints from `EndpointPool` are now in the kill-switch allowlist (Linux and Windows), so switching to a spare port works with the kill switch on.
- **Windows WFP kill switch wired:** the full-tunnel owner uses the installed Windows Firewall lockdown when present (block survives a crash of chimera.exe) and otherwise `wfpguard` (portable runs), keyed to the tunnel adapter's own LUID. `platform.WindowsProtectedIPv4Plan` gained an optional caller-owned `Guard` stage; the WFP guard is applied before any route change, re-verified every 15 s, and released after routes and DNS are restored.

### Verification
- New tests: full-tunnel admission and refusal cases, `ConfirmStartup` matrix, WFP-guard plan ordering and validation, spare endpoints in the allowlist, setup script in both modes. Full `tools/ci/check.sh` passes; Windows packages vet, staticcheck and test-compile with `GOOS=windows`.
- **Live (Linux, network namespaces, real desktop app, profile from the setup script):** web and DNS through the VPN (server and resolver saw the server's address); the ISP path blocked (ping 100% loss, direct HTTP refused); server killed → no traffic and no leak; OFF → direct internet, original resolv.conf, ip rules and nft tables restored; server restart → client recovered by itself; primary port dead → failover to the spare port under the kill switch.

### Not tested here
- Windows at runtime (WFP and firewall paths). The WFP filters belong to the process: if chimera.exe crashes in a portable layout, Windows removes them and the tunnel adapter, so traffic is no longer blocked. Installed layouts use the persistent firewall lockdown.

## 16. Round 11 (19 Dec): Chimera Autopilot, stage 1 (self-adapting transport)

Goal from the owner: every module on, and Chimera deciding by itself which transport to use depending on the network it faces. The five backend-internal toolkit packages stay off by the owner's decision (they would replace WireGuard's own replay, index and handshake code and do nothing against censorship).

### What was added
- **The brain (`chimera-core/controller/autopilot`, pure, fake-clock tests).** A ladder from cheapest to hardest to block: direct UDP (mobility's port and IP moves inside it), QUIC, HTTP/3, padded TLS over TCP 443. It reuses the controller's carrier policy (probation, failure threshold, exponential backoff, return to the preferred rung after 10 stable minutes, straight back to the working rung if that return fails) and adds a health signal, a plain-language assessment (threat 0–4) and a per-network memory.
- **A health signal that cannot be fooled by one-way blocks.** Handshake times and byte counters keep moving when a censor drops only the client's direction (the server keeps retrying its handshake towards the client). Autopilot instead counts authenticated data delivered into the TUN device and, when idle, sends an ICMP echo (fallback: a DNS query) to the server's tunnel address. Only a full round trip counts. Detection of a mid-session block: about 20 s (was about 2 minutes with counters).
- **Live switching (`integration/awg/autopilot.go`).** A switch changes only where encrypted packets go: straight to the server, or into a local carrier relay. Device, keys, routes, full tunnel and kill switch stay up. A switchable bind admits only the active transport, so late packets from the previous transport cannot drag the endpoint back. Mobility runs only on the direct rung. Carrier credentials are written to a private per-session directory and removed on disconnect.
- **One profile carries everything:** `ChimeraAutopilot`, `AutopilotServerName`, `AutopilotCA`, `AutopilotCert`, `AutopilotKey` (inline base64 DER), `AutopilotQUIC`, `AutopilotHTTP3`, `AutopilotTLS`; servers add `AutopilotClientPins`. Strict validation (CA-issued leaf, ECDSA/Ed25519 key, IPv4 literals, distinct UDP ports, keepalive 1–30 s on clients, no manual carrier).
- **Server:** runs the QUIC, HTTP/3 and padded TLS listeners beside direct UDP. Carrier servers now accept up to 64 device pins (QUIC/HTTP3 were 4, TLS 1). The TLS server can relay from its own loopback port, so it coexists with HTTP/3 on UDP 443.
- **Credentials:** `chimera-server --autopilot-init DIR` creates a per-server ECDSA P-256 CA and server certificate; `--autopilot-client DIR` issues a device certificate and prints the profile lines.
- **Setup script:** Autopilot on by default (`--no-autopilot` to opt out); opens UDP 8443 and 443 and TCP 443; spare ports move to 4500 and 3478; `add-client` issues a certificate and adds its pin; status shows Autopilot.
- **Kill switch:** every Autopilot transport is an allowed outer destination from the start, so switching never needs a firewall change.
- **Visibility:** `autopilot` in the status API, a line on the home screen ("Autopilot: connected over QUIC — plain VPN traffic is blocked on this network"), and an Autopilot row in Settings > Features. The Controller module now reports active (its policy runs inside Autopilot).

### Verification
- Unit tests: brain ladder, failover mid-session, step-down, failed step-down, memory per network, everything-blocked never stops; adapter bind, rung configurations, kill-switch targets, probe target, 9 profile refusals; setup script with Autopilot (client and server lines, private CA, firewall, add-client pins). Full gate: format, vet and staticcheck (Linux and Windows), race tests.
- **Live (Linux namespaces, real app, profile from the setup script, full tunnel and kill switch on):**
  - open network: direct, web and DNS through the VPN;
  - censor drops plain VPN UDP mid-session: on QUIC 18 s later, web and DNS fine;
  - censor drops all UDP: moved through HTTP/3 to padded TLS on TCP 443, web and DNS fine;
  - all UDP blocked from the start: TLS reached in 115 s; after reconnecting on the same network it started on TLS and was up in 7 s;
  - TLS reset as well (everything blocked): kept cycling, no leak through the ISP path;
  - blocks lifted: back on QUIC within 10 s, then back on direct after 10 stable minutes.

### Not done yet (stages 2 and 3)
- Multipath is not on the ladder yet. The TLS and multipath servers relay one device at a time; several devices on TLS at once needs per-session relays.
- Windows: the code compiles; carrier credentials, the ICMP probe and the WFP permits for the extra transports need a Windows run. Network memory is Linux-only for now (Windows works without it).

## 17. Round 12 (19 Dec): Autopilot on Windows (stage 3, code)

- **Credentials:** on Windows the session directory and files are created with a protected DACL (current user, SYSTEM, Administrators; inheritance blocked) through `CreateDirectory`/`CreateFile` security attributes, which is exactly what the carrier loaders' `winsecret` check accepts. Unix keeps 0700/0600 (in `/run` for root on Linux).
- **Round-trip probe:** Windows uses the system ICMP service (`IcmpSendEcho`, iphlpapi), which needs no raw socket and no administrator rights; one echo in flight, one-second timeout. Unix keeps raw ICMP with the DNS fallback.
- **Network memory on Windows:** the default route and the gateway's hardware address come from `GetIpForwardTable` and `GetIpNetTable`. The table parsers are pure and tested on every platform.
- **Admission:** a new test proves both one-button desktop paths (Windows and Linux) admit the full-tunnel Autopilot profile the setup script writes.
- **Kill switch:** already complete. The Windows owner allowlists every Autopilot transport (UDP and TCP) in both WFP and the firewall lockdown, which accept TCP endpoints, and loopback relays are permitted.
- **Windows CI tests** (run by the existing `windows` job): the credential files pass `winsecret` and the QUIC loader, the ICMP service answers, and the network identity is read.
- **Linux regression (live):** open network on direct, plain VPN blocked → QUIC, credential directories removed on disconnect (client and server).
- `docs/WINDOWS-TEST.md`: a step-by-step Windows test with firewall rules that simulate a censor.

Still needs a real Windows run: everything above compiles and passes cross-platform checks, but no Windows machine has executed it.

## 18. Final debug (19 Dec)

- Full gate with 10-second fuzzing on all 51 targets: format, vet and staticcheck (Linux and Windows), race tests, WireGuard upstream module, Windows maintenance tool, page tests, build tooling, setup script, fuzzing. All passed.
- **Fixed:** credential directories of a crashed or killed process stayed in `/run` until reboot. Directory names now carry the PID and a new session removes those whose process is gone (test added; verified live after a SIGKILL).
- **Fixed in developer smoke scripts** (outside CI): three assertions written as `! cmd` never failed under `set -e`; `grep -q` at the end of pipelines could fail at random under `pipefail`; `install.sh`'s unit check rewritten as an explicit loop. Every shell script in the tree is now shellcheck-clean.
- Removed one test-only helper; every Go file carries an SPDX header; no private keys or secrets in the tree.
- **Final live run (Linux, fresh setup, real app):** open → direct; plain VPN blocked → QUIC in 24 s; all UDP blocked → TLS in 60 s; no leak through the ISP path at any point; server killed → traffic blocked, no leak; server restarted → traffic back in 10 s; OFF → direct internet, firewall tables and DNS restored, no credential files left.

## 19. Round 13 (19 Dec): Chimera Intelligence

The old `controller/intelligence` package was an advisory performance scorer used only by the lab controller. It now also holds **Chimera Intelligence**, the threat model that drives Autopilot in the app.

### Threat model (`intelligence/threat.go`, pure, fake-clock tests, fuzzed)
- **Evidence:** transport established / never connected / cut after a measured lifetime, deliberate rotations, carrier errors (resets, refusals, EOF), round-trip probe RTT and loss, spare-port failover, transports left for throttling.
- **Hypotheses with confidence and evidence:** `port_block`, `vpn_protocol_block`, `quic_block`, `udp_block`, `tls_interference`, `connection_kill_timer` (with the timer, from three or more cuts within 30% of each other), `throttling` (probe loss ≥25% or RTT >3× baseline; two degraded UDP transports read as UDP throttling), `server_unreachable`. Only transports actually tried count; cuts that a confirmed kill timer explains are not misread as protocol or port blocks.
- **Plan:** a ranked transport order from learned per-network odds (Beta priors from the ladder, decayed counts, session failures, hypothesis damping, overhead cost), proactive rotation at 70% of a learned kill timer, the Morph posture, whether to leave a degraded transport, and plain-language countermeasures.
- **Memory:** a small per-network model (counts, lifetimes, RTT baselines, throttling) persisted through Autopilot's hashed memory and sanitised on load (`FuzzRememberedModel`).

### Autopilot brain v2 (`autopilot/autopilot.go`)
Own mechanics instead of the generic carrier policy: per-transport probation (direct 20 s, spare port 12 s, carriers 25 s), failure threshold, exponential backoff, **port hopping across the endpoint pool before leaving direct UDP**, trials of cheaper transports after 10 stable minutes with immediate return on failure, **rotation to a fresh connection** without counting it as a failure, **leaving throttled transports**, a sticky diversity posture (5 minutes), and status with hypotheses, actions, posture, rotation interval and live probe quality.

### Adapter
- Probes every tick; replies are timed on arrival by a reader goroutine (Unix raw ICMP) or by `IcmpSendEcho` (Windows). Fixed during testing: a read deadline already in the past made Go skip queued replies, and collecting replies at the next tick inflated RTTs to 2 s.
- Rotation: direct UDP cycles the server ports (main and spares) with mobility paused; carriers restart, which opens a new connection from a new local port.
- Morph posture: diversity sets the sender-side shaping profile to Diversity and raises timing jitter (at least 800 µs, at most the 2 ms cap); normal restores the profile's values; disconnect restores them too. Sender-only, so the server needs nothing.
- Status API: `threats`, `actions`, `posture`, `rotate_every_seconds`, `probe_loss`, `probe_rtt_ms`, per-transport `score`. The home screen shows the reading and up to three countermeasures; Settings > Features lists Intelligence.

### Live tests (Linux namespaces, real app, setup-script profile, full tunnel and kill switch)
| Simulated adversary | What Intelligence read | What Autopilot did |
|---|---|---|
| main port 51820 blocked | `port_block` 0.75 | spare port in 25 s, stayed on direct UDP |
| all plain-VPN ports blocked | `vpn_protocol_block` 0.85 | QUIC after trying both spare ports |
| all UDP blocked | `udp_block` 0.90 | TLS on 443, skipping HTTP/3 (20 s from QUIC) |
| every flow cut 20 s after it starts (nftables flow-age sets) | `connection_kill_timer` 0.70, timer 16 s | fresh connection every 11.2 s; 44 of 46 web requests succeeded over 100 s |
| 45% random loss on all UDP | `throttling` 0.80, "UDP is throttled" | direct → QUIC → TLS in 111 s, then 0% probe loss |

No leak through the ISP path in any scenario; OFF restored direct internet, firewall tables and DNS, and removed the credential files. Full gate passed, including the new fuzz target.

### Limits
- Throttling detection uses probe loss and latency; a throttle that only caps bandwidth without loss or added delay is not detected.
- A real network change mid-session that happens to repeat at similar intervals could be read as a kill timer after three cuts; the cost is a brief reconnect every few seconds, and a clean period does not reset it within the session.
- Windows: compiled and cross-checked; needs a real run (`docs/WINDOWS-TEST.md`).

## 20. Round 14 (20 Dec): Intelligence v3 — racing, standby, diagnosis, no own pattern, self-correction

### What was added
1. **Transport racing.** When Autopilot leaves a transport and more than one disguised transport is eligible, it opens up to three carriers at once (QUIC, HTTP/3, padded TLS) and puts the tunnel on the most preferred one that connects (a 1.2 s grace lets a preferred but slightly slower carrier win; 9 s limit). Losers are closed; entrants that failed are cooled down and reported to Intelligence with their error. Direct UDP is the tunnel itself and is not raced.
2. **Warm standby.** While healthy, every 3–7 minutes (random) the next-best carrier's connection is opened in the background without the tunnel and closed again; the outcome feeds Intelligence (a carrier that connects scores higher; one that cannot is marked).
3. **Active diagnosis.** After every failure, after a failed race and every ~minute while waiting, Autopilot checks (a) whether this device has a default route at all and (b) whether a plain TCP connection to the server's TLS port opens, times out, is refused or is unreachable. Only destinations the kill switch already allows are contacted. Intelligence uses it to separate: own network down (`local_network_down`: nothing is learned, no transport is penalised, the session resumes when the network returns), server unreachable (TCP times out: 0.92), TLS cut after TCP opens (`tls_interference` 0.85), and `deep_inspection` (carrier connections open but tunnel traffic inside them dies; padded TLS is then favoured). The network is also checked every tick, so an outage pauses Autopilot immediately.
4. **No pattern of its own.** Rotation intervals vary ±20% per connection, backoffs ±20%, the "try a cheaper transport again" period ±20%, standby checks 3–7 min, kill-timer checks ±30%, and the per-tick probe leaves at a random moment within the tick.
5. **Self-correction.** A kill timer is re-checked after ~5 minutes of rotation (then 10, 20, …) by skipping one rotation: traffic received well past the expected cut-off disproves it (lifetimes dropped from memory, rotation stops); a cut confirms it. A carrier that connects in a race or standby check loses its session failure mark. A confirmed kill timer suppresses the resets, losses and failed sessions it causes, so they are not misread as TLS interference, throttling or inspection.

### Live tests (Linux namespaces, real app, setup-script profile, full tunnel and kill switch)
| Scenario | Result |
|---|---|
| All UDP blocked mid-session | spare ports tried, then a race: TLS won 2 s after the race started; 49 s in all (was 77 s), now with 8 s spare probation |
| All UDP blocked + TLS reset after the TCP handshake | diagnosis "TCP open"; read `tls_interference` 0.85 + `udp_block` 0.80; no leak |
| Everything to the server dropped | diagnosis "TCP timed out"; read `server_unreachable` 0.92 |
| Client's default route removed for 28 s | `local_network_down` 0.95, zero failures recorded; back on direct 6 s after the route returned |
| Every flow cut 20 s after it starts | rotation gaps 10–14 s (randomised); self-check after ~6 min confirmed the timer; 109 of 118 web requests succeeded once learned |

### Fixed during testing
- A kill-timer check was first judged on "still marked healthy", which lags the real cut by the 12 s receive window; it now needs traffic received after a deadline of timer + max(timer, 20 s).
- A confirmed kill timer produced spurious `tls_interference` and `throttling` readings; they are now explained by the timer.
- A TLS cut after TCP opens was read as deep inspection; deep inspection now requires carrier connections that opened and then carried nothing.
- Disconnecting during a race waited for the race to time out; background work is now cancelled first.
- Warm standby seen live: 3 min 54 s into a calm session, "warm standby check of quic: connects".
- Two pre-existing flaky transport tests hardened (they failed once each under full-suite load): the QUIC hybrid test treated the receiver legitimately cancelling a malicious over-cap stream as a failure, and the TLS back-pressure test checked port release without allowing the kernel a moment. Full gate passed afterwards.

## 21. Round 15 (20 Dec): server disguise against probing and DPI

What a censor could see before this round (live capture on the rig, old carriers):

| Observer | Saw |
|---|---|
| Passive DPI, every TLS and QUIC connection | server name `chimera-ac2373349527` in the clear |
| Passive DPI, raw QUIC | protocol `chimera-wg-quic-hybrid-v2` in the clear |
| Active probe, TCP 443 | handshake cut (browsers' ALPN refused), certificate from "Chimera Autopilot CA" |
| Active probe, UDP 443 / 8443 | `tls: certificate required` / `no application protocol` |

Now (new module `transport/door`, wired into all three carriers):

- Every visitor gets the same self-signed RSA-2048 website certificate, named after the machine (or `--domain`). Nobody is asked for a client certificate. ALPN is `h2,http/1.1` on TCP and `h3` on UDP.
- Devices send no server name (they verify the certificate against the server's IP) and prove themselves after the handshake. The proof is the device certificate plus an ECDSA signature over the session's TLS exporter value, so it cannot be used on another connection. It travels in a padded knock on TLS, in the CONNECT `Authorization` header on HTTP/3, and in a DATAGRAM (resent until acknowledged) on raw QUIC.
- Anyone else gets a generated website, different on every server and replaceable in `/etc/chimera/site`. TCP serves it over HTTP/2 and HTTP/1.1, with `Alt-Svc` advertising HTTP/3. UDP 443 and 8443 serve it over HTTP/3. Raw QUIC is an ordinary HTTP/3 connection until the device's knock arrives. The website's HTTP/3 control stream is the server's first unidirectional stream, which devices skip. Junk, replayed knocks and unadmitted devices get `400 Bad Request`. Plain HTTP on 443 gets Go's HTTPS-server answer. Visitors use their own 256 slots and never hold the tunnel's exclusive endpoint.
- Profiles gain `AutopilotSite` on both sides, plus `AutopilotSiteKey` and `AutopilotSiteDir` on the server. `chimera-server --autopilot-init` gains the `--autopilot-site-name`, `--autopilot-endpoint`, `--autopilot-domain` and `--autopilot-site-dir` options. The setup script turns the disguise on by default and adds `--domain`, `--site-dir` and `--no-disguise`. Its new `enable-disguise` command upgrades an earlier install in place: the device certificates stay valid, and every saved device profile gets the website certificate and the new server name.

Live results (Linux rig, real app, full tunnel and kill switch, the same censor steps as R13–R14):

| Step | Transport | Passive view of the device's ClientHello |
|---|---|---|
| VPN UDP ports blocked | QUIC on 8443 | no server name, ALPN `h3` |
| UDP 8443 blocked too | HTTP/3 won the race against TLS | no server name, `h3` / `h2,http/1.1` |
| all UDP blocked | padded TLS, 10/10 web requests | no server name, `h2,http/1.1` |

Active probes from the internet side, with the device connected over TLS: HTTP/2 200 on TCP 443 and HTTP/3 200 on UDP 443 and 8443, all the same page. The certificate was CN=`vm` (the machine's name), issued by itself. The server never asked for a client certificate. `/admin` gave 404. Random bytes and fake knocks gave 400. The tunnel carried 10/10 web requests throughout the probing.

Still visible: the Go TLS library's ClientHello fingerprint, which differs from a browser's, and the shape of a long-lived busy connection.

## 22. Round 16 (20 Dec): several devices on TLS, Chrome's handshake

- **Several devices on the TLS fallback.** A door listener now carries up to 64 device sessions at once. Each gets its own loopback UDP socket to WireGuard, so every device appears at its own address and replies are not mixed up. A device may hold four sessions, for example while reconnecting or during an Autopilot race. Beyond that its oldest session ends, so the newest wins and a device never waits for a stale session to time out. Tests: `TestDoorCarriesSeveralDevicesAtOnce`, `TestDoorNewestSessionOfADeviceWins`, `TestDoorSessionsLimits`.
- **Bug found and fixed (present since R11).** On a server with two or more enrolled devices, the Autopilot carriers (QUIC, HTTP/3 and TLS) did not start at all. Their configuration check demanded exactly one WireGuard peer, so after `add-client` the server fell back to direct UDP only. The carrier configs now carry one placeholder peer: the carriers relay to the server's own WireGuard port, which tells devices apart by key. The adapter end-to-end test now uses a two-peer server and fails without the fix.
- **Chrome's handshake.** The device side of the TCP door uses uTLS v1.8.2 (BSD-3-Clause) with the Chrome 133 profile. Measured JA4: `t13i1515h2_8daaf6152771_d8a2da3f94cd`, which is the published fingerprint of Chrome 133–144 for a bare IP address. Go's own handshake would be `t13i1311h2_f57a46bbacb6_f50d94e863eb`. A test pins this. The profile offers TLS 1.2 renegotiation like Chrome does, so uTLS withholds the exporter; the device unlocks it once TLS 1.3 is confirmed. New dependencies: uTLS v1.8.2, brotli v1.0.6 (MIT) and klauspost/compress v1.17.4 (BSD-3-Clause). Their sums were fetched straight from GitHub and match the public checksum database. They are recorded in `THIRD-PARTY-NOTICES.md`. `THIRD-PARTY-LICENSES.txt` (generated by `tools/third-party-licenses.sh` from the modules actually linked) now ships in the server package and covers all 11 third-party modules, including quic-go, golang.org/x and AmneziaWG, whose texts were missing before.
- **Not covered.** Current Chrome, late 2026, has a newer fingerprint (`t13d1517h2_8daaf6152771_cb7bf5808d99` per FoxIO); uTLS has no profile for it yet. The QUIC and HTTP/3 handshakes are still quic-go's.

Live (two devices in separate namespaces, all UDP from both blocked, real apps with full tunnel and kill switch): both reached TLS 35 s after connecting and stayed healthy. Simultaneous web requests from both: 30/30. The passive capture of each device's ClientHello read `SNI=(none) ALPN=h2,http/1.1 JA4=t13i1515h2_8daaf6152771_d8a2da3f94cd`. A prober visiting meanwhile got the website.

## 23. Round 17 (20 Dec): Intelligence round 4

New file `chimera-core/controller/intelligence/adapt.go`, wired into the engine, the brain and the adapter:

- **Thompson sampling.** `SampleOrder` draws each transport's chance of success from its posterior (a normal approximation around the plan's estimate, with the spread its evidence allows) and then subtracts the transport cost. The brain uses the drawn order for failover and race choices, retries of cheaper transports, and standby checks. Leaving a degraded transport still follows the expected order. A draw of 0.5 reproduces the plan exactly, so the tests stay deterministic.
- **Throughput and speed caps.** The adapter reads WireGuard's `rx_bytes`/`tx_bytes` for the server peer. The engine keeps sustained download rates and each transport's best on the network (`PeakKbps`, remembered, decayed by 10% per session). A ceiling is flat busy samples within 20%. A cap reading (`bandwidth_cap`) needs that ceiling three times below the same transport's best (0.45), raised to 0.7–0.75 when probes show the queue (round trips doubled) or drops (loss of at least 10%) of a speed limit. Another transport's best counts only with that queue evidence. At 0.6 or more Autopilot leaves, unless another transport was held to about the same ceiling (the network itself is capped; it stays put).
- **Slow decline.** A 90-probe history per transport. `getting_worse` (0.5) means the median rises from each quarter to the next by at least a tenth of a rise of 40% or more, at least 25 ms in total (a single step does not count), or loss rose by 15 points while still under 25%. The plan's `EarlyStandby` makes the brain check the next transport at once, then at most every 2 minutes.
- **Shape evolution.** A shape is a Morph padding profile plus timing jitter and gap, all sender-side. Under classification pressure (inspection, throttling not explained by a cap, or slow decline, at 0.5 or more on the transport in use) the engine picks a shape by Thompson sampling over up to 6 shapes per network, seeded with 3. A quarter of the time, or when the best draw is poor, it mutates the best one: jitter ×0.5 to ×2, gap ±1.5 ms, sometimes the other profile. A shape that keeps the connection alive and undegraded for 3 minutes survives; a cut or degradation fails it. Results are remembered and checked on load. Evolution stands down after 5 minutes without pressure. The adapter applies shapes to Morph (profile, jitter, gap, timing on) and restores the profile's own values afterwards.
- **Memory** is now saved again every 5 minutes of a stable session, not only once. The status gains `rate_kbps` and `shape`, and the app shows the live rate.

Live (Linux rig, real app, full tunnel and kill switch):

| Test | Result |
|---|---|
| The device learned about 850 Mbit/s on direct UDP, then the censor capped direct UDP at 1 Mbit/s (htb with a queue) | Cap read and left in about 20 s; downloads went from 1.0 to about 47 Mbit/s on QUIC |
| QUIC's own ceiling (about 47 Mbit/s) after direct UDP's 850 | No false reading (fixed during testing: ceilings are now judged against the same transport first) |
| Loss creeping up 1 point every 9 s | At about 15%: throttling, and shape evolution applied live to Morph. At about 19%: "slowly getting worse" and an early HTTP/3 check, sooner than the regular 3–7 min |

Fixed during live testing:
- A slower transport was read as possible interference.
- A speed cap started shape evolution; throttling explained by a cap now no longer counts, and evolution starts only while the transport in use is under pressure.

Not tested live: latency creep (no netem in this kernel; it is covered by unit tests), and whether evolution wins against a censor that classifies by traffic shape (selection and memory are unit-tested).

## 24. Round 18 (20 Dec): full debug before release

Checks run on the whole workspace (98k lines of Go plus tests), for Linux and Windows:

- A checker built from Go's own analysis passes (nilness, unused writes, shadowing, lost cancels, HTTP bodies, wait groups and others), plus three checks written for this round: dropped errors, `return nil` right after `err != nil`, and `defer` inside loops. golangci-lint could not be used: its binary was built with Go 1.25 and cannot read Go 1.27 packages. Of about 1,500 reports per platform, none was a defect in shipped code. Dropped errors are closes of read-only files and connections; written files check their close. Shadowed variables are the safe `if err := …` form. The "returns nil" reports return nil pointers, not errors. The rest are redundant nil checks or are in tests.
- The full test suite three times in random order with the race detector: all passed, no flaky tests, no data races.
- Every fuzz target for 20 s instead of 3 s.
- shellcheck on all 46 shell scripts: clean. The web UI scripts parse, and its four script tests pass.
- Windows code read by hand along the test path: tunnel adapter and LUID, WFP kill switch (permits never override Windows Firewall blocks, so the censor rules in WINDOWS-TEST.md work), routes, DNS, ICMP probe, network identity, server store (DPAPI), elevation, installer.

Fixed:

| Where | Bug | Fix |
|---|---|---|
| Autopilot memory (Windows) | The memory file was rejected unless its mode was 0600 or stricter. Go reports every Windows file as 0666, so network memory never loaded on Windows: step 4 of WINDOWS-TEST.md would always fail. | The mode check applies outside Windows only (the file is in the user's own %AppData%). |
| Website disguise on TLS 443 (server) | Handshakes, website visitors and connected devices shared the listener's 256 slots, devices for their whole session, and the website had no read or write timeout. One host holding about 256 slow connections could lock every device out of the TLS fallback. | Devices return their slot once their proof checks out (they are bounded by the 64 sessions). One address holds at most 32 unproven slots. Website requests time out (60 s to read, 120 s to write). |
| `Install-Chimera.cmd` | It ran the installer script without `-ExecutionPolicy Bypass`, which Windows 10 and 11 block by default, and did not ask for administrator rights. | It asks for elevation and bypasses the policy for this one script. |
| `Install-Chimera.ps1` | Without the lockdown script it said full-tunnel profiles are refused. That is no longer true: chimera.exe brings its own WFP kill switch. | Message corrected. |
| Windows full-tunnel connect | PowerShell started once per endpoint for the physical route, and once per endpoint for each route check, although Autopilot lists one server address 4–5 times. | One lookup and one host route per address. |

Live (Linux rig, real app, full tunnel and kill switch), after the fixes:

| Test | Result |
|---|---|
| Connect | Direct UDP, browsing and DNS through the tunnel |
| All UDP blocked while another host held 300 silent connections to port 443 | The server kept 32 of them and closed the rest. The device reached TLS in 81 s; browsing and DNS worked. |
| Server stopped | Nothing got through, through the tunnel or around it. Recovered 6 s after the server returned. |
| OFF | No routes, nftables tables or tunnel left behind; plain internet works. |

## 25. Round 19 (20 Dec): repository cleanup for public release

This log moved from `CHIMERA-1.0-WIRING-AUDIT.md` to `docs/ENGINEERING-LOG.md`. 517 tracked files were removed from the tree; all of them remain in the git history and in earlier source archives. Earlier sections of this log name some of them.

Removed, because nothing in the code, tests, CI or packaging used them:
- About 290 top-level release-candidate and batch notes, acceptance and staging reports, provenance tables and per-release checksum lists (RC5–RC10, BATCH15–95, A0.0x, REVIEW-*, SOURCE-REVIEW-29, FROZEN-598, API baselines), plus the stale whole-tree `SHA256SUMS.txt`.
- Duplicates: `LICENSE-APACHE-2.0` (identical to `LICENSE`), `VERSION.txt`, and the older `THIRD_PARTY_NOTICES.md`.
- `RC9-DEBUG1-evidence/`, `docs/project/`, `docs/titan-*`, `docs/architecture/` and the STAGE and VPN-1.0-RC documents in `docs/`.
- 16 GitHub workflows that targeted old branches. `ci.yml` remains and runs `tools/ci/check.sh`.
- About 70 one-off build and qualification scripts in `tools/` for old candidates, with their tests. Also removed: `integration/backendinterop/`, `tools/contribution-tests/`, `tools/parallel_lab/`, and per-module history (controller `evidence/` and debug notes, PQ lifecycle changelog and checksums).

Kept: installers and service files (`deploy/`, `deployment/`, the Netguard Windows scripts), module READMEs, example configurations, test data, every licence file, and the helper scripts that kept code or tests use, with their tests.

The core boundary check now runs on every gate. `tools/export_core_candidate.py` held the rules that keep Chimera's own modules free of WireGuard and AmneziaWG imports, but its check already failed: its provenance tables predated files added since round 15. `tools/core_boundary.py` applies the same rules to all 27 core modules (`transport/door` added) and to the desktop host, including files excluded by build tags. It allows uTLS and its compression libraries, which the TLS disguise added in round 16. It passes on the current tree, and `tools/test_core_boundary.py` now includes a case that must fail on a backend import.

Rewritten for a public repository: `README.md` (overview, quick start, build, layout, licence), `apps/chimera/README.md` (it described release candidate 7), `SECURITY.md` and `CONTRIBUTING.md`. Corrected: `LICENSE-SCOPE.md` and `NOTICE` (how the AmneziaWG module is used at build time), and the READMEs that pointed at removed files.

## 26. Round 20 (21 Dec): final sanity check

Checks run on the release tree:

- Every program built for linux/amd64, linux/arm64, windows/amd64 and windows/arm64 (17 programs for Linux, 15 for Windows).
- Vet with every optional build tag (`chimerapq`, `chimeraexternal`, `chimeraintegration`, `chimera_native_acceptance`) for Linux and Windows.
- A scan of every tracked file for private keys, tokens, real addresses, e-mail addresses, personal names and local paths. The current tree is clean: test keys are placeholders, and the IP addresses are public resolvers, documentation ranges or test values. The git history holds the notes removed in round 19, and seven of them name the GitHub account.
- PowerShell syntax: no PowerShell here, so CI's Windows job now parses every `.ps1` file with the PowerShell parser. The fuzz job's label no longer hard-codes a target count.
- A fresh live run from the released server package: unpack, `chimera-setup.sh`, the firewall file and config check the service runs, the server, and two devices with their own links to it.

Found and fixed:

| Where | Bug | Fix |
|---|---|---|
| Backend UDP bind (server) | With UDP receive offload (on by default on current Linux), the bind reads a batch and splits it, but the split copies each datagram's bytes and sender and drops its control data: the address the datagram was sent to (IP_PKTINFO). Sticky sockets lost that address, so a server with several addresses answered from whichever one the kernel chose. A device that reached a spare address because the main one was blocked would be pulled back to the blocked one. Upstream wireguard-go has the same code. | `prepare_awg.py` hook: the split keeps each datagram's control data. Verified by reversing the hooks on the prepared copy and applying them forward. `TestBackendRepliesFromTheAddressItWasReached` (Linux) fails without the hook. |
| Full-tunnel clients (Linux and Windows) | WireGuard followed the source address of the server's replies. Under the full tunnel only the configured transport addresses leave outside the tunnel, so following any other server address routed the outer packets into the tunnel itself. Live: a 6 MB/s loop, no traffic for 10–30 s after connecting, then a false "port blocked" and a needless move to a spare port. | Full-tunnel clients pin the server endpoint (`DisableSomeRoamingForBrokenMobileSemantics`, as WireGuard's mobile apps do). Autopilot and failover still set it explicitly. Servers and split-tunnel clients keep roaming. |
| Autopilot after a server restart | TLS failed while the server was down and went into a cool-down. Autopilot then waited on direct UDP, already known to be blocked, until the cool-down ended, although its own check reported the server's TLS port open again. Live: 127 s offline after a restart under a UDP block. | When the TCP check of the server's TLS port turns from refused or timeout to open, the TLS cool-down ends. UDP cool-downs stand, because the network may block those whatever the server does. Live afterwards: both devices back 15 s after the restart. |

Live results from the package, with both fixes and two devices:

| Test | Result |
|---|---|
| Connect | Both browse from the first two seconds, and the server answers device 2 from the address it reached. The old server package with the new app also works at once: the endpoint pin alone prevents the loop. |
| Plain VPN ports blocked for device 1 | HTTP/3 in 40 s; device 2 unaffected, with no false readings |
| All UDP blocked for device 1, then device 2 | TLS in 25 s and 85 s; both share the website disguise |
| Server stopped | Nothing gets through, either through the tunnel or around it |
| Server restarted | Both back in 15 s |
| OFF | Both clean: original DNS restored, no tables, rules or tunnel |

One OFF failed during testing, a test-setup artifact: both app instances shared one filesystem, so the second could not find its DNS backup (`/var/lib/chimera/dns/`, one per machine). It kept the kill switch on and said how to restore DNS, which is the designed behaviour. With a private `/var/lib/chimera` per device, both shut down cleanly.

The optional plain-WireGuard backend (`integration/wireguard`, off by default) has the same upstream split code and is not patched.

## 27. Round 21 (21 Dec): release cleanup, post-quantum key renewal, 1.0.0

The goal: one current system with every part wired, nothing left that the app
or server cannot reach, WireGuard and AmneziaWG code kept apart from
Chimera's, and post-quantum protection as a headline feature.

### What was removed

Duplicates and old designs, each superseded by something in the current
system:

| Removed | Replaced by |
|---|---|
| Windows split design: `chimera-controller`, `chimera-windows-worker`, `chimera-windows-coordinator`, the session launcher, controller host, coordinator IPC and the separated-install scripts | The one-button app, which owns its session directly |
| Old post-quantum runtime (a TLS 1.3 side channel, a traffic gate that held packets until a PQ key existed, `chimera-pqlifecycle`, the netguard PQ kernel gate) | The new post-quantum key renewal below |
| Offline profile editor, profile vault and desktop settings store | The app's Servers page and fixed telemetry defaults |
| Enrolment records (`ordinary-enrolment-record`, `ordinary-verify-enrolment`, `ordinary-profile-from-record`, vault commands, `ordinary-session-check`) | `ordinary-identity` / `ordinary-profile` / `ordinary-add` and `chimera-setup.sh add-client` |
| Lab flags (`-preconfigured-tun`, `-inherited-tun-fd`, `-full-tunnel-worker`, `-transport-uid`, `-require-continuous-pq`, protected-service observer) and the external worker modes of app and server | The default session |
| `chimera-netguard`, `chimera-profile` and other standalone tools | `chimera recover` and the app's own subcommands |
| Plain WireGuard adapter (`integration/wireguard`) | The AmneziaWG adapter, the only backend |
| Multipath | Parked; it stays in the git history |

Then a reachability pass. deadcode (golang.org/x/tools, built offline)
listed every function the app and server cannot reach, on Linux and on
Windows. A function was removed when it was dead on every platform that
compiles its file; then the tests of removed code, the imports they left
and the helpers staticcheck reported unused. The tree went from 1,632 Go
files (197,459 lines) to 742 (82,387). Every package left is linked into
the app or the server, apart from two test kits. Seven Go files stay MIT
(down from ten).

### What was wired in

- **Post-quantum key renewal** (`chimera-core/pq`, standard library only).
  Every device gets its own random 256-bit preshared key from
  `chimera-setup.sh`. Ten seconds into a session and then every 20 minutes,
  device and server run a hybrid ML-KEM-768 + X25519 exchange inside the
  tunnel (UDP 51831 on the server's tunnel address) and replace the key with
  HKDF over both secrets, salted with the current key. Each side keeps the
  profile key, the newest agreed key and the one before; a lost
  confirmation makes the device fall back within 15 s, and a device that
  lost its stored keys gets back in after about three minutes, when the
  server tries its earlier keys. Keys are stored root-only on Linux
  (`/var/lib/chimera/pq`) and with DPAPI on Windows. The page shows
  "Post-quantum: on (ML-KEM-768 + X25519), key renewed N minutes ago".
- **`chimera recover`** removes what a killed full-tunnel session left:
  original resolv.conf, policy rules and routes of table 11806, then the
  kill switch (Windows: the firewall lockdown, if installed). It refuses
  while a tunnel exists.
- **Endurance analysis** runs on every endurance export (`analysis.json`).
- **Features list** now reports what runs: QUIC and TLS are active while
  they carry the tunnel and standby while Autopilot can switch to them;
  the kill switches are active when installed; the backend-SDK entries and
  the planner "Controller" entry are gone.

### Bugs found and fixed

| Where | Bug | Fix |
|---|---|---|
| Windows startup readback | Still refused any session reporting post-quantum state, so every profile from the new setup would have been cut off right after connecting | Post-quantum is part of every confirmed session |
| Endurance probe | Only a lab profile probed at all; the server answered only `10.203.71.2` on a fixed address, was never started with its responder, and a full-tunnel server's gateway firewall dropped the probe port | Every setup profile probes the server address it names; the server answers every enrolled device on its own tunnel address; setup starts it with `--endurance-probe`; the gateway admits the port |
| Renewal after a restart | The handshake completed during connect, before the renewal loop started, so the loop waited for a newer one and took a 30 s "recovering" detour | A handshake on a fresh device counts; handshakes are re-requested every 5 s while verifying |
| `chimera recover` | A host without IPv6 failed on `ip -6` and kept the kill switch | A missing address family has nothing to undo |
| Server profiles with preshared keys | `ordinary-add` refused them | Allowed |

### Live results (two devices, server package 1.0.0)

| Test | Result |
|---|---|
| Connect | Both renew within 26 s of connecting; web and DNS fine |
| App restart | Resumes with the renewed key at once, renews again 10 s later |
| Server restart | Both browse again in 14 s on the renewed keys the server restored |
| Device lost its keys | Back in 169 s on the profile key; the other device unaffected |
| UDP blocked | Autopilot moves to TLS in 53 s; the next renewal runs over TLS |
| App killed mid-session | Kill switch holds; `chimera recover` restores DNS, routes and browsing; a second run is a no-op |
| Endurance test on device 2 | Probes 6 of 6 through the tunnel (median 5 ms); the export holds `analysis.json` |

Version: 1.0.0.

## 28. Round 22 (22 Dec): final sanity check before publishing

### Tests restored

The round 21 cleanup deleted tests of live code along with tests of removed
designs: when a shared test helper or a thin exported entry point went, every
test that used it was pruned. Several packages were left with no tests at all.
Every surviving package's round 20 tests were brought back and kept only if
they compile against the current code; tests of removed designs (old
post-quantum, multipath, TLS generations, inherited or preconfigured TUN, the
coordinator) stay out. Calls that passed the removed `fullTunnel` flag as
`false` were rewritten to the current functions. Where a test needs an entry
point the shipped code no longer exports, a `testsupport_test.go` file adds a
thin wrapper over live code. Wrappers that would have carried their own logic
(a separate padded-session writer, a reimplemented eligibility check, a
reverify helper) were not kept, nor were their tests.

New unit tests cover packages that had none: `awgpolicy`, `trafficguard`,
`transportcontrol`, `genomeengine`, `morphengine`, `profileimport` and
`diagnosticexport`. Workspace tests: 57 packages, all passing with the race
detector.

### Dead code removed

| What | Why |
|---|---|
| Adapter packet-port path (`packet_port.go`, its manager branches, the `TunnelPacketPort` contract) | Only the deleted Windows coordinator created it |
| `ResourceKind` / `ResourceIntent` contracts | No user |
| TLS listener generation fence (`GenerationFence`, `GenerationPorts`) | Experimental; nothing set it and no test ran it |
| `configstorefs` stub API for other systems and the config-store integration tests | The config store was deleted in round 21 |
| Genome token-policy publish/apply methods | Nothing called them; the token bucket has no profile option and stays off, the hourly budget is the active limit |
| `winstartup.Decision` | No user |
| Eight unused `go.mod` requirements, a stale `replace` and an empty `go.sum` | Nothing imports them |

`releaseverify.SigningMessage` is back in the shipped code: it is the signer's
half of the format `chimera verify-release` checks.

### Other fixes

- The server's endurance summary line is written every 10 minutes instead of
  every 10 seconds; with the probe on by default it filled the journal.
- `chimera version` and `chimera-server version` print 1.0.0; the page shows
  the version and title from the build.
- The Windows package no longer includes the two experimental lockdown
  scripts.
- The gate now also vets the opt-in test tags (`chimeraintegration`,
  `chimera_native_acceptance`).
- Module READMEs rewritten where they described removed code or carried
  rights-review wording (tlsbridge, coreruntime, configengine, dataplaneengine,
  transportcontrol, winstartup, releaseverify, diagnostics, connectionhealth,
  faultlab); `awgpolicy`'s package comment likewise.
- SPDX headers on the remaining scripts, unit file and page.

### Licence check

788 Go files: 781 Apache-2.0, 7 MIT (the files NOTICE lists). No upstream
code outside those seven; every linked dependency is permissive (MIT, BSD-3,
Apache-2.0). `GO-SOURCE-LICENCE-MAP.csv` regenerated.

### Live results (two devices, packages built from this tree)

| Test | Result |
|---|---|
| Connect | Both authenticated, kill switch on, web and DNS through the tunnel, first post-quantum renewal done |
| UDP blocked on device 1 | Autopilot detects it (0.65, then 0.90) and moves to TLS in 79 s; device 2 stays direct |
| Server restart | Both pass traffic again; device 1 on TLS, device 2 on QUIC; post-quantum state kept |
| OFF | No interface, firewall table or policy rule left; default route and resolv.conf restored |
| App killed mid-session | Kill switch holds; `chimera recover` restores resolv.conf, the policy rule and the firewall |
| Server uninstall | Service, binary and firewall removed; keys and profiles kept (`--purge` deletes them) |

Version: 1.0.0.

## 29. Round 23 (22 Dec): AmneziaWG obfuscation on by default

Setup never set AmneziaWG's own obfuscation, so direct UDP traffic looked like
plain WireGuard. It could not have: any AmneziaWG key marked a profile as
using "backend extensions", which every ordinary policy refuses (server
validation, `ordinary-add`, the app's split and full tunnels).

### What changed

- **Profiles.** The obfuscation keys (`Jc`, `Jmin`, `Jmax`, `S1`-`S4`,
  `H1`-`H4`) are no longer extensions. They change only how the tunnel's own
  packets look and run inside the backend's own socket, so the kill switch
  covers them. Other AmneziaWG keys (timers, cookies, trailers, header
  protection, I-packets) still are. The parser checks the values before any
  device exists: at most 128 junk packets of at most 1280 bytes, `Jmin` not
  above `Jmax`, header ranges that parse and do not overlap (unset ones
  count as WireGuard's 1-4), and the existing size bounds for `S1`-`S4`.
  Profiles with obfuscation keep Chimera's local observation defaults.
- **I1-I5.** The parser required plain hex, which the backend reads as no
  packet at all, and refused the backend's real tag format
  (`<b 0x...><r 16>`). It now checks the tag format.
- **Setup.** Install generates one set of random values per server and
  writes it into `server.conf` and every device profile;
  `obfuscation.conf` keeps it for `add-client`. Junk: 3-6 packets of
  40-80 up to 190-680 bytes. Handshake padding: `S1`, `S2` 15-150, `S3`
  15-100, chosen so the three padded handshake sizes differ. Headers: four
  disjoint random ranges above 4, shuffled. No `S4`: Morph already varies
  data packet sizes, and `S4` would push full-size packets past a 1500-byte
  path. `--no-obfuscation` leaves it off; `enable-obfuscation` turns it on
  for an earlier install and updates every saved profile. `status` shows it.

### Tests

- Parser tests for admission, the remaining extensions and each check.
- The encrypted loopback test runs direct and QUIC with obfuscation, records
  every datagram the client sends, and requires no plain WireGuard header,
  no 148-byte initiation, and the junk burst before the padded initiation
  (the plain cases confirm the recording sees plain headers).
- The setup test checks the values in the server and every profile, after
  install, `add-client` and `enable-obfuscation`.

### Live results (two devices, packages built from this tree)

| Test | Result |
|---|---|
| Capture on device 1's link, connect and browse | 130 datagrams, none with a plain WireGuard header or handshake size; the first four are junk (42-192 bytes), then the 248-byte padded initiation (148 + S1 100) |
| Both devices | Authenticated, web and DNS through the tunnel, post-quantum renewal done |
| UDP blocked on device 1 | TLS in 42 s, carrying the obfuscated tunnel |
| Device profile without the values | No handshake: the server ignores plain WireGuard |

## 30. Round 24 (22 Dec): keepalives, header protection, Chrome's QUIC handshake, leftovers

### Data padding and header protection (AmneziaWG 2.0)

- **Setup.** Each server now also gets `S4` (16-40 random bytes in front of
  every data packet, keepalives included) and a random 256-bit
  `HeaderProtectionKey`. With the key, the backend encrypts each handshake
  message after its padding, and each data packet's header (type, receiver,
  counter), with ChaCha20, the nonce being the first 12 padding bytes. To
  keep full-size packets within a 1500-byte path, obfuscated profiles use
  MTU 1380 (1420 without obfuscation); `enable-obfuscation` lowers the MTU
  of the server and every saved profile too. `obfuscation.conf` has 12
  lines now.
- **Profiles.** `HeaderProtectionKey` joins the obfuscation keys (not an
  extension). With it, `S1`-`S4` must each be at least 12 (the nonce comes
  from the padding); the backend refuses anything shorter when the device
  starts, the parser now refuses it first.
- A server installed with round 23 keeps its earlier values (no `S4`, no
  key): `enable-obfuscation` refuses because obfuscation is already on.
  Reinstalling gives the new values.

### Chrome's QUIC handshake (door carriers)

- quic-go builds its handshake with crypto/tls, so the QUIC and HTTP/3
  carriers sent Go's ClientHello. `tools/prepare_quic.py` (modelled on
  `prepare_awg.py`: pinned v0.59.1, checksum verified, copied out of the
  module cache, anchored edits, local `go.work` replace) adds two hooks to
  quic-go: `quic.SetClientTLS`, which may supply the client side of the TLS
  handshake (crypto/tls otherwise, exactly as upstream), and
  `quic.SetInitialConnectionIDLength`. The server side is untouched.
- `transport/quicbridge/browser_hello.go` supplies uTLS with Chrome's QUIC
  ClientHello: TLS 1.3 only, the three TLS 1.3 suites, no GREASE except the
  ECH offer, Chrome's twelve extensions in random order (ALPS, Brotli
  certificate compression, empty Trust Anchor IDs, X25519MLKEM768 and
  X25519 key shares, Chrome's signature algorithms ending in
  rsa_pkcs1_sha1), quic-go's transport parameters shuffled with a GREASE
  parameter, an 8-byte first destination connection ID, no source
  connection ID, 1250-byte Initial packets. JA4
  `q13d0312h3_55b375c5d22e_178839b6cec1`, Chrome's; the signature list was
  confirmed by computing the JA4 hash, which matches only with
  rsa_pkcs1_sha1 at the end.
- quic-go decides the TLS stack before it has the dial context, so the hook
  returns a connection that chooses at `Start`: Chrome's handshake when the
  context is marked, crypto/tls otherwise. The door proof needs the TLS
  exporter, which a crypto/tls `ConnectionState` copied from uTLS cannot
  carry (calling it would panic), so the exporter of each browser
  connection is kept by the carrier.
- Only the door carriers (website disguise, the default) use it. The older
  client-certificate carriers keep crypto/tls: they announce themselves
  anyway (their own ALPN, a client certificate), and they accept Ed25519
  server certificates, which Chrome's signature algorithms do not cover.
- **Upstream quic-go bug, fixed by the bridge.** quic-go splits a client's
  ClientHello around its SNI and ECH extensions and sorts the cuts with a
  comparison that ignores an unused cut on its right. A ClientHello with an
  ECH offer and no SNI (what a browser sends to an IP address, as door
  profiles without a domain do) kept the unused cut first and the client
  never sent its first packet. The comparison now puts unused cuts last.
- Residual: transport parameter values (flow-control windows, idle timeout)
  are quic-go's, since they must describe what quic-go enforces; sessions
  are not resumed; packets after the handshake are quic-go's.

### Build: go.work no longer points at directories that do not exist

The committed `go.work` replaced AmneziaWG with `../prepared-backend`, a
directory outside the repository. On a fresh checkout `go mod download all`
(the first step of CI, release, the README and the setup script's source
build) failed on it. The committed `go.work` now has no such replace; the
prepare scripts add theirs. `tools/ci/require-prepared.sh`, sourced by the
gate and the packaging scripts, stops with the fix if either module is not
prepared (it asks `go doc` for a hook, so it needs no paths and works on
Windows). CI, release and the setup script run both prepare scripts.

### Leftovers

- **Genome token bucket settings.** `ChimeraTokenCapacity` (0 to 2^30
  bytes, 0 = off) and `ChimeraTokenRate` (0 to 2^20 bytes per second;
  nonzero while a capacity is set). Unset, they follow the hourly budget:
  a burst of one minute's share and a refill of one second's share (64 MiB
  per hour: 1,118,481 bytes and 18,642 bytes per second). The engine passes
  them to the device's existing bucket.
- **File names.** 137 files with round or version numbers in their names
  (`biocore_v93.go`, `scheduler_v61.go`, `batch53_admission_test.go`, ...)
  now say what they hold (`biocore_evidence_ledger.go`,
  `scheduler_size_aware.go`, `admission_test.go`, ...). Renamed with
  `git mv`; no name clashes, no change to any OS or architecture build
  constraint, nothing referred to the old names. Identifiers are unchanged.

### Tests

- Parser: header protection with each short `S`, without `S4`, a short key;
  token bucket defaults, bounds, explicit and off; the device engine test
  for burst, refill and off.
- Loopback (real backend): the obfuscated modes now also require that no
  datagram is 32 bytes.
- Setup: 12 values, the key's format, `S1`-`S4` of at least 12, `S4` at
  most 40, MTU 1380 in every obfuscated file and 1420 without.
- QUIC: the ClientHello's JA4, extensions, groups, key shares, versions and
  absence of GREASE; that the order varies; the transport parameters keep
  their values and gain one GREASE parameter; on the wire, as a Go server
  sees it, a browser dial has Chrome's JA4, a 1250-byte first datagram, an
  8-byte destination ID and the same exporter on both sides, and a plain
  dial keeps Go's; both door carriers use it; settings uTLS cannot carry
  are refused. The existing door tests dial an IP address, so they also
  cover the quic-go fix (they hang without it).

### Live results (two devices, packages built from this tree)

| Test | Result |
|---|---|
| Capture on device 1's link, connect and browse | 181 datagrams: no plain WireGuard header, no 32-byte datagram; keepalives are 61 bytes (32 + S4 29); the data header is unreadable (type in the H4 range in 9 of 181, the 4% chance; no receiver index seen twice; no counter below 2^32); junk (4, 186-254 bytes) then the 199-byte initiation (148 + S1 51) |
| Both devices | Authenticated, web and DNS, post-quantum renewal done |
| Direct UDP and TCP 443 blocked on device 1 | QUIC in 15 s, web and DNS through it. Its Initial, decrypted from the capture: 1250 bytes, 8-byte destination ID, no source ID, JA4 `q13i0311h3_55b375c5d22e_178839b6cec1` (Chrome's, without SNI because the profile names the server by IP address, as Chrome does) |
| All UDP blocked on device 1 | TLS in 18 s |
| UDP unblocked | After about 10 minutes of stable TLS, the Autopilot stepped up to HTTP/3 (it climbs one rung per stable period, by design); web through it |
