# Project status: 1.3.0

| Area | Status |
| --- | --- |
| Windows app | Released for AMD64 and ARM64. Installer, update from 1.2.0, removal, start with Windows, tunnel adapter, kill switch, recovery and a change of network tested on GitHub's Windows machines. On AMD64 also browsing through a real server on the same machine and moving between tunnels while connections are cut. Browsing through a server across the internet not tested yet |
| Android app | For Android 8 and later. The whole VPN tested on emulated phones with Android 11 and 15 against real servers in isolated networks: kill switch, DNS, IPv6, all transports, Wi-Fi and mobile network, backup server, always-on VPN, a crash, and a capture for leaks. Not tried on a real phone yet. Not in the Play Store |
| Mac app | For Apple and Intel processors. The whole VPN tested on GitHub's Macs against real servers in a small Linux machine beside it: kill switch, DNS, IPv6, all transports, changes of network, backup server, crash recovery, start with the Mac, and a capture for leaks. Not tried across the internet yet. Not registered with Apple, so macOS warns the first time |
| Linux app and server | Released for AMD64 and ARM64. Tested end to end in isolated networks, including blocked transports, ports and server addresses, moving between networks, crash recovery and a capture of all client packets for leaks |
| Server installation | Tested on AMD64 and ARM64: service, second device, restart, update from 1.2.0, removal, setup from the app over SSH, and next to Docker, ufw and firewalld |
| Backup servers | Tested with two servers in isolated networks on Linux, with a capture for leaks, and on Windows with two servers on the same machine. Not tested across the internet yet |
| Two servers in a row | Tested with two servers in isolated networks on Linux, Mac and Android, with a capture for leaks and a look at what the first server sees, and on Windows with two servers on the same machine. Not tested across the internet yet |
| Ad and tracker blocking, speed test | Tested in isolated networks on Linux. How many ads the public list catches was not measured |
| IPv6 | Tested in isolated networks on Linux, with a capture for leaks, and on Windows through a real server on the same machine. Not tested with a real provider's IPv6 yet. Servers with IPv6 only are not supported |
| Hiding traffic patterns | Measured with made-up websites in a lab, by us only. See [what was measured](TRAFFIC-HIDING.md) |
| Race tests, static analysis, fuzzing | Passed on GitHub, with source tests on ARM64 as well |
| Known vulnerabilities | None found reachable from the code by the scan for 1.3.0 |
| Go module | [Published](https://pkg.go.dev/github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk): 23 modules in one, without the VPN backend and QUIC transport |
| Python package | [Published](https://pypi.org/project/chimera-morph/): controls the installed app |
| Code signing | Not done |
| Independent security review | Not done |
| Real mobile or censored networks, long-running use | Not tested |

What each job checks is described in [release qualification](RELEASE-QUALIFICATION.md), and what changed in each version in the [changelog](../CHANGELOG.md). Passing these tests is not a security certification. The [frozen target](FROZEN-TARGET.md) lists longer-term requirements that are not all implemented.

The original 1.0.0 build is documented in its [local qualification](R24-LOCAL-QUALIFICATION.md) and [runner findings](R24-RUNNER-FINDINGS.md). Its packages do not contain the later fixes and should not be used.
