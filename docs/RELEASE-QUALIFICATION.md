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
| Linux VPN (AMD64, ARM64) | `tools/ci/e2e_linux.py`: server and app in isolated networks. Full tunnel, VPN DNS, key renewal, fallback to QUIC/HTTP3 and TLS when blocked, recovery, hopping to a ready tunnel when an address or all UDP is blocked, behaviour at 10% packet loss, moving between networks while connected, network memory, hiding of traffic patterns, connecting when the app starts, kill switch after a crash, clean disconnect. All client packets are captured and any leak fails the job. |
| Linux VPN, IPv6 | `tools/ci/e2e_ipv6_linux.py`: the same lab with IPv6 beside IPv4. IPv6 websites through the tunnel, moving between the server's IPv4 and IPv6 addresses while one is blocked, networks with IPv6 only, an older profile and a computer without IPv6, kill switch and `recover` for both, and the server's settings afterwards. All client packets are captured here too. |
| Linux VPN, backup server | `tools/ci/e2e_backup_linux.py`: two independent servers. The one in use is switched off or cut off while a program keeps sending; the other has to take over without a packet leaving outside. Also no server at all, no network, OFF and a crash in the middle of a move. |
| Linux VPN, two servers in a row | `tools/ci/e2e_second_linux.py`: websites see the second server, the first one sees no website, and the client's network sees the first server only. Key renewal with both, UDP blocked, another network, the second server off, and choices that cannot be kept. |
| Linux VPN, last step | `tools/ci/firewalls_linux.py`: the server next to the real Docker, ufw (also with IPv6) and firewalld, and with its usual ports taken by other programs. Browsing through the tunnel, the `check` command, the app's "no internet" message, and an uninstall that leaves the other rules as they were. |
| Server install (AMD64, ARM64) | `tools/ci/qualify-server-install.sh`: systemd service, `check` and `check --fix`, second device, restart, a taken port 443, complete uninstall, an update from the released 1.2.0, and turning IPv6 on there. |
| Server install, second step | `tools/ci/qualify-server-setup.sh`: `chimera setup-server` against a real SSH server: confirming its key, a wrong password, sudo with a password, a key with a passphrase, a second device, and updating 1.2.0. |
| Windows VPN through a real server (AMD64) | `tools/ci/qualify-windows-live.ps1`: the installed Windows app and a real Chimera server in WSL on the same machine. Browsing, VPN DNS, key renewal, a 20 MiB download, and moving to a ready tunnel while ports, server addresses, all UDP and all IPv4 are blocked. IPv6 websites through the server, and IPv6 blocked with a profile that does not carry it. A backup server that takes over. How long ON takes. |
| Windows (AMD64, ARM64) | `tools/ci/qualify-windows.ps1`: installer, update from the released 1.2.0, start with Windows, removal, driver library signature, tunnel adapter, IPv6 routes, kill switch while the server is unreachable, the server route following a change of network, and the block after the app is killed, and every way back: ON, Restore internet, `recover`. |
| Source tests (ARM64) | The Linux race tests and native network tests, and the Windows tests, on ARM64. |
| Extended fuzzing | Every fuzz target for five minutes. |
| Vulnerability scan | Known vulnerabilities reachable from the code. |

The **Mac** workflow (`.github/workflows/mac.yml`) does the same for the Mac
app, on Apple and Intel processors. It opens the app as a person would, from
the DMG, and then runs `tools/ci/e2e_mac.py`: the Mac gets a second network
that leads to a small emulated Linux machine with two Chimera servers, a
website and a DNS server. The test is the cable in between, so it sees every
packet. It covers the kill switch, DNS, IPv6, all transports, other networks
and none, ON and OFF in quick succession, protection that another program
removes, every way back after a crash, a backup server, and starting with the
Mac.

The **Android** workflow (`.github/workflows/android.yml`) runs
`tools/ci/e2e_android.py` with the packaged app on emulated phones with
Android 11 and 15. It uses the app as a person does: opens it, reads the
screen, presses ON and answers Android's question. The phone's only way out is
a recorded line to a router with two Chimera servers and a website. It covers
the tunnel, DNS, IPv6, all transports, Wi-Fi, mobile network and none, ON and
OFF in quick succession, a backup server, a profile read from QR codes with the
phone's camera, and Android's always-on
VPN with "Block connections without VPN" through a restart and a crash.
Android's own checks of the network go past every VPN; the test allows those
and nothing else.

It does not cover a server across the real internet, real mobile or censored
networks, long-running stability, code signing or an
independent security review. Those remain manual; see
[Testing Chimera on Windows](WINDOWS-TEST.md).
