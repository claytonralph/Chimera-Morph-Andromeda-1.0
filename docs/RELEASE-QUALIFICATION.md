# Chimera 1.0.0 release qualification

The release workflow stages a draft, not a public release. Review all native
qualifications before publication. Source, application, server, SDK and developer
kit packages must refer to the same committed source. The SDK contains local
`chimera.dev` modules; external registry publication is a separate task.

1. Run CI on main: Linux race tests, vet, staticcheck, UI, setup and tooling;
   Windows tests and PowerShell parsing; all fuzz targets.
2. Run the package workflow and verify SHA256SUMS. Check both Windows installer
   packages with `-CheckPackage`, including the expected executable architecture.
3. Run the documented Windows and Linux native VPN checks on dedicated test
   machines with TUN/WFP access. Test recovery, leak protection, connection
   lifecycle and installation/uninstallation. ARM64 execution requires ARM64 hosts.
4. Review the retained third-party notices and signing policy. SHA-256 manifests
   establish integrity, not publisher identity. Do not assert signed artifacts
   or production certification before evidence exists.
5. Publish the draft only after the mandatory checks have passed.

## Automated native qualification

The **Qualification** workflow (`.github/workflows/qualification.yml`) builds
the packages once and tests those same files on disposable GitHub machines. Run
it from the Actions page before each release; every job keeps its evidence.

| Job | What it establishes |
| --- | --- |
| Linux VPN (AMD64, ARM64) | `tools/ci/e2e_linux.py`: server and app in isolated networks. Full tunnel, VPN DNS, key renewal, fallback to QUIC/HTTP3 and TLS when blocked, recovery, hopping to a ready tunnel when an address or all UDP is blocked, behaviour at 10% packet loss, moving between networks while connected, network memory, kill switch after a crash, clean disconnect. All client packets are captured and any leak fails the job. |
| Server install (AMD64, ARM64) | `tools/ci/qualify-server-install.sh`: systemd service, second device, restart, complete uninstall. |
| Windows (AMD64, ARM64) | `tools/ci/qualify-windows.ps1`: installer, driver library signature, tunnel adapter, kill switch while the server is unreachable, the server route following a change of network, and the block after the app is killed, and every way back: ON, Restore internet, `recover`. |
| Source tests (ARM64) | The Linux race tests and native network tests, and the Windows tests, on ARM64. |
| Extended fuzzing | Every fuzz target for five minutes. |
| Vulnerability scan | Known vulnerabilities reachable from the code. |

It does not cover traffic from a Windows device through a live server, real
mobile or censored networks, long-running stability, code signing or an
independent security review. Those remain manual; see
[Testing Chimera on Windows](WINDOWS-TEST.md).
