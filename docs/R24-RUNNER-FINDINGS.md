# R24 native runner findings

First run: [CI 51129597499](https://github.com/claytonralph/Chimera-Morph-Andromeda-1.0/actions/runs/51129597499), source revision `e6066059a026c2f8bd16f70b2925aee1e8399a67`.

- Linux and Windows ordinary and tagged vet passed; Linux gofmt, fuzz inventory and staticcheck passed. Linux verified the repository file checksums and reconstructed all ten original assets.
- The 28-target fuzz job and separate documentation-link job both passed. The Linux race suite failed in the AWG package; Windows failed in AWG and diagnostic export. Subsequent native platform and Windows packaging steps were skipped by the existing quality gates.

| Failure | Correction |
| --- | --- |
| Genome actual AWG budget (both hosts) | The default one-minute token burst for the 128-byte/hour test is two bytes. It correctly denies the larger optional padding choices. The hard-ceiling integration test now explicitly configures a 128-byte burst and 1-byte/s refill; both token and hourly bounds remain active. The parser regression also preserves the two-byte default. |
| Windows diagnostic publication | The Windows read-only directory handle rejects directory flush. A canonical, pinned and identity-checked local directory now uses no-replace same-volume write-through MoveFileEx, followed by opened-file identity, flush and bounded byte readback; Unix retains link and directory sync. Added a concurrent no-replace publication test. |
| Autopilot credential privacy | POSIX permission bits on Windows were not meaningful; use the production bounded private-file reader (Windows opened-handle DACL verification). Retain the exact 0600 check on Unix. |
| Windows native full-tunnel admission | The negative owner fixture now injects an unavailable owner; the separate positive-owner fixture remains. Actual WFP admission and protection gates are unchanged. |
| Windows encrypted QUIC loopback | The runner logged Winsock WSAECONNRESET during relay startup, consistent with an asynchronous ICMP port-unreachable response. Handle this receive-completion status as a retry of the already-requeued receive; other statuses and shutdown checks are unchanged. Added a native Windows closed-port-then-valid-receive regression. The original full encrypted loopback test remains required. |

Local checks of the corrected source passed: diagnostic export and profile/parser race tests, Linux and Windows tagged vet, changed-package staticcheck, Windows diagnostic and AWG test-binary compilation, Autopilot and deterministic owner-admission tests, and Linux QUIC, HTTP/3 and obfuscated QUIC encrypted loopback. Local direct UDP and the integrated Genome test failed at socket setup with operation-not-permitted, before their assertions; these remain mandatory native checks.

The correction is pending a complete native rerun. No assertion of Windows write-through power-loss qualification, native VPN protection or security certification is made. The original published R24 assets remain an immutable historical candidate. Rebuild all distributions from the corrected source after native qualification. Retain the release signing, native ARM64 and end-to-end gates.
