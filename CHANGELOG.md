# Changelog

## Unreleased

- A new logo, in the app and as its icon on Windows, Mac and Android. The Windows app had no icon of its own before.

## 1.3.0

Two servers in a row, ad blocking, your devices in the app, and a speed test.

- New: **two servers in a row**. Choose a second server under Settings, and your traffic goes through the selected server to that one, and from there to the internet. The first server knows your address but sees only encrypted traffic to the second. The second sees the websites but only the first server's address. It needs two servers, best from two different companies, and it is slower. If the second server cannot be used, there is no connection: the app never goes on with one server without telling you.
- New: **Block ads and trackers**, a switch under Settings. Your server then gives no address for the names of known ad and tracking services, for this device only. It uses the public StevenBlack list and fetches it once a day, only if a device wants it. Advertising that comes from the website itself, as on YouTube, stays.
- New: **see and remove the devices of your server** in the app, under Servers. A removed device can no longer connect. On the server: `chimera-setup.sh list-clients` and `remove-client NAME`.
- New: **Speed test** of the connection to your server: delay, download and upload.
- New: **Find the fastest** measures which of your saved servers answers first.
- **Update your server for the ad blocking and the speed test.** With an older server the app says that it needs the update. For two servers in a row, older servers work, but the second one is faster with this version.
- Server: packets that are too large for a network on the way no longer get lost for minutes. They are sent in pieces.

## 1.2.0

Chimera for Android.

- New: **the Android app**, for Android 8 and later. It shows the same page as on a computer. Everything the phone does goes through the VPN: VPN DNS, Autopilot with all its transports, IPv6, post-quantum key renewal, hiding of traffic patterns and backup servers.
- Add a server on the phone by scanning a QR code, by opening a profile file, or under **Set up a new server**, which adds the phone to your server by itself.
- New on computers: **Show as QR code** under Servers shows a saved profile to a phone. Each device needs a profile of its own.
- While the VPN is on, nothing goes past it, also when the connection to the server is lost. If Android closes the app, it comes back by itself within seconds; until then the phone uses its normal internet, unless you switch on Android's own **Always-on VPN** and **Block connections without VPN**; the app has a button that leads there, and Android then starts the VPN by itself.
- Clearer words on the page while connected: "Connected" instead of "Authenticated tunnel", no more "IPv6 blocked" when IPv6 goes through the VPN, and no "Press ON" while it is on.
- Server setup: fix the end of the setup and of `show-client` on servers where `qrencode` is installed. A profile is too big for one QR code, and the script stopped there with an error.
- Fix: with **Connect at start**, OFF now also ends the attempts to connect that are still going on. Before, the VPN could come on again a few seconds later.
- Fix on Windows: saving a server or a setting no longer fails while another program, such as a virus scanner, reads the file.
- Servers need no update.

## 1.1.0

Chimera for Mac.

- New: **the Mac app**, for Apple and Intel processors, macOS 13 or later. It is the same app with the same page: full tunnel with the kill switch, VPN DNS, Autopilot with all its transports, IPv6, post-quantum key renewal, hiding of traffic patterns, backup servers, server setup, and starting with the computer.
- The kill switch uses the Mac's own packet filter and adds to its rules without changing them. Your DNS settings are not changed either: Chimera adds an entry of its own and takes it away again. If something else removes one of the two while the VPN is on, Chimera puts it back within seconds.
- After a crash the internet stays blocked until you press ON or **Restore internet**, or restart the Mac.
- macOS warns when you open the app the first time, because it is not registered with Apple. The [Mac guide](docs/MAC.md) says how to allow it.
- Known limit on a Mac: connections that Safari and Apple's own programs had open before ON are cut by macOS, but each can still send a last packet to the website it was connected to.
- All systems: fix the tunnel staying on a dead connection for a minute or more. It happened when the network blocked the connection within a second or two of a move to it, although another one was ready. In our lab, 78 such blocks in a row were each passed in under 10 seconds.
- Linux: when the computer changes from one network card to another, the tunnel is no longer pointed back at the profile's first address while it is using another one.
- All systems and the server: fix a possible crash when the tunnel closes while traffic patterns are being hidden and packets are still arriving.
- Servers need no update to work with this version, and existing profiles work on a Mac. If you hide traffic patterns, update the server as well.

## 1.0.9

A backup server that takes over by itself, and a faster ON for Windows.

- New: **backup servers**. If the server in use stops answering, or loses its own internet connection, the app moves to another of your saved servers. The kill switch stays up during the move, so nothing leaks. Turn it on under Settings; you need at least two saved servers.
- The move takes up to a minute, because Autopilot looks for other ways to the same server first. It stays with the backup while that works; OFF and ON go back to the server you chose.
- A saved server is only used as a backup if its profile protects as much as the chosen one, and gives the server's address as numbers instead of a name.
- **Windows: ON is about three times as fast**, 7 to 9 seconds instead of 21 to 31 on the test machines. The app runs its network commands in one PowerShell session instead of starting PowerShell for each of them.
- Works with servers and apps from 1.0.3 on. Servers need no update for this.

## 1.0.8

IPv6 goes through the VPN, and the VPN works over IPv6.

- New: **IPv6 inside the tunnel**. On a server with IPv6, devices reach IPv6 websites and services through the VPN. Before, IPv6 was only blocked. The kill switch covers both, and the server is what websites see.
- New: **reach the server over IPv6**. If a network blocks or loses the server's IPv4 address, the running session moves to IPv6 within seconds, and back. Networks that have IPv6 only work too, and IPv4 websites open through them.
- A new server turns IPv6 on by itself, and so does `update` on an existing one, if the server has IPv6. `enable-ipv6` does it later; `--no-ipv6` leaves it off.
- **A device needs app 1.0.8 and its new profile for IPv6** (`show-client NAME`). Existing profiles go on working with IPv4, and IPv6 stays blocked on those devices, as before.
- The app says what happens to IPv6: through the VPN, or blocked.
- Devices get private IPv6 addresses, so websites that offer both IPv4 and IPv6 are mostly still opened over IPv4. That is how systems choose; nothing is lost by it.
- A server that has IPv6 only is still not supported: setup needs a public IPv4 address.
- Linux: the app starts far fewer helper programs to watch the network while it is connected.
- Fix the VPN not connecting for several minutes after OFF was pressed at the very moment a post-quantum key was being renewed, on a slow connection. This has been possible since keys are renewed.
- Windows: fix ON failing with a server that offers three addresses. The kill switch accepted 16 ways to reach a server; it now takes as many as a profile can name.
- Works with servers and apps from 1.0.3 on.

## 1.0.7

Hides traffic patterns, sets servers up from the app, and starts with the computer.

- New: **hide traffic patterns** (Settings; off, light or strong). An observer who cannot read the tunnel can still guess websites from the rhythm of the traffic. Packets now get one of two sizes, and the server and the device mix in empty packets at an even pace. In our test with 20 made-up websites, a classifier that named the right one in 92% of cases fell to 32% (light) and 12% (strong); blind guessing gives 5%. It uses about 2.5 (light) to 3.7 (strong) times the data for browsing and makes pages slower. It does not make anyone invisible; see [what was measured](docs/TRAFFIC-HIDING.md). The server has to run 1.0.7 to hide its side too.
- New: **set up a server from the app** (Servers > Set up a new server). Enter the address and password of a fresh Linux server; Chimera installs itself there over SSH, adds the profile, and says which ports a provider's firewall has to allow. A server that already runs Chimera is updated, and this computer is added to it. The server's key is shown for confirmation before the password is sent, and the password is not stored. Also as `chimera setup-server`.
- New: **start with the computer** and **turn the VPN on when Chimera starts** (Settings), on Windows and on Linux with systemd.
- Importing a profile file now adds it to the list in one step, named after the file.
- Back sooner after an outage: when the server or the network returns, the tunnel is up again within a few seconds, instead of up to half a minute.
- Starting Chimera while it is running opens the running one.
- Windows: the installer updates an existing installation and keeps servers and settings. **The 1.0.4 to 1.0.6 installers refused to do that**, although their release notes said to install over the old version. If you were stuck there: close Chimera and run the 1.0.7 installer.
- Windows: `Uninstall-Chimera.cmd` removes the app. Before, there was only a list of what to delete by hand.
- Works with servers and apps from 1.0.3 on.

## 1.0.6

Works on servers that are not empty, says what is wrong, and moves between tunnels on Windows as it does on Linux. The Windows app was tested through a real Chimera server for the first time, which found three of the faults below.

Server:

- Fix devices that connected but had no internet when the server runs ufw, Docker or firewalld. Those refuse forwarded traffic by default; the tunnel now gets an exception in each.
- Setup leaves ports that a website, Docker container or other VPN already uses to them, says so, and takes others.
- Fix one busy port turning off all of QUIC, HTTP/3 and TLS. Now only that transport is missing.
- Stopping the server no longer turns off forwarding that Docker or another VPN has come to rely on.
- New `check`: before an install it shows what would clash; afterwards it finds out why something does not work and says how to fix it. `check --fix` repairs the service and firewall settings.
- New `update`: installs a new server version and keeps every key, port and profile. Before, only a new installation did it.
- `uninstall` removes only the firewall rules that setup added.

App:

- Say "Connected, but no internet" when the server answers but does not pass traffic on, or cannot look up names, and say when a server does not answer at all.
- Fix memory that was never freed: each time the VPN was turned on and off, about 2 to 4 MB stayed in use until the app was closed.
- Windows: fix ON failing with "backend startup not confirmed" on a network where Chimera had learned to start on QUIC, HTTP/3 or TLS.
- Windows: fix a working tunnel being given up because of one lost test packet.
- Windows: fix the route to a server that is not behind the default router, such as one on the same local network, being moved to that router after a few seconds.


## 1.0.5

Ready tunnels, IP hopping and per-server ports. Measured with a real tunnel between isolated Linux networks, asking the server ten times a second while the path in use was cut:

| What was blocked | Time without an answer |
| --- | --- |
| The server address in use | 2.4 to 3.4 s |
| All UDP | 3.1 to 3.8 s |
| All UDP and the address in use | usually 3 to 5 s, at most 6.3 s |

- Keep two more tunnels connected beside the one in use, each differing in transport and server address. When the one in use goes silent, move the running session to one that is ready. `AutopilotTunnels = 1` in a profile's `[Interface]` turns this off, 2 keeps one ready.
- IP hopping: a server with up to three public IPv4 addresses can offer them all, with `--extra-addresses` at install or `add-address` later. Every transport uses every address, the kill switch allows exactly those, and the address that worked is remembered for each network. Profiles have to be imported again after adding an address.
- Port hopping: a new server gets one spare port of its own besides 4500 and 3478. One hop now changes the port and the address together.
- Send a handshake as soon as a new path is open instead of waiting up to five seconds for the tunnel's next retry.
- A network change is recognised together with a silent connection, so the network that was left is not blamed.
- Works with 1.0.3 and 1.0.4 servers, and 1.0.3 and 1.0.4 apps work with a 1.0.5 server. A 1.0.3 app can take longer to leave a network that blocks all UDP, because it tries the extra port first.
- Linux: "Restore internet" also removes the routing exceptions for the server's address.
- The app shows how many backups are ready.
- With ready tunnels, an idle connection used about 24 KB a minute in the test lab.

## 1.0.4

Autopilot connects and recovers faster, and learns more from less. Measured with real tunnels between isolated Linux networks:

| | 1.0.3 | 1.0.4 |
| --- | --- | --- |
| First connection where plain VPN and UDP are blocked | 41 s | 10 s |
| Second visit to that network | 41 s | 5 s |
| Moving to that network while connected | not back after 41 s | 10 to 13 s |
| Moving back to an open network while connected | not back after 60 s | 3 s |

- When direct UDP stays silent for four seconds, the other transports are tried at the same time instead of one after another. Direct UDP keeps trying meanwhile.
- Notice when the device joins another network, start afresh there and keep a separate memory for each network.
- Windows: the route to the server follows when the device joins another network. Before, it kept pointing at the old router until the VPN was turned off and on.
- Fix a tunnel that could stay dead after a change of network: when its port was briefly busy, the VPN's socket stayed closed, or moved to another port that the TLS and QUIC transports did not follow. 1.0.3 could be affected on Linux.
- Remember a network after 20 seconds of use instead of three minutes, and when the VPN is turned off.
- Do not hold it against the network when the server itself was away.
- Look for a cheaper transport in the background, and test direct UDP for at most eight seconds. In simulation, this cuts interruptions on a network that blocks UDP from about 11 minutes to about 80 seconds in four hours.
- Do not switch transports because of ordinary Wi-Fi packet loss. At 10% loss, 1.0.3 switched every four minutes in simulation.
- Add a network simulator to the tests that scores Autopilot against fixed limits, and network changes to the Linux and Windows qualification.

## 1.0.3

- Windows: the kill switch now stays in place if Chimera crashes or is killed. Before, Windows removed it and traffic continued outside the VPN. Restarting Windows still clears it.
- When Chimera is opened after a crash, it says that the internet is still blocked and offers **Restore internet** as well as reconnecting. On Linux this does the same as `chimera recover`.
- A second copy of Chimera, or `chimera recover`, can no longer remove the kill switch of a running session on Windows.
- Linux server: if port 443 is briefly busy at startup, keep trying instead of running without the port 443 transports. If another program keeps the port, `chimera-setup.sh` now says so.

## 1.0.2

- Fix stalled downloads and dropped connections on the TLS transport (used when a network blocks all UDP). Batches of padded packets were sized without their padding, so a busy connection could exceed the batch limit and be closed. Affects 1.0.0 and 1.0.1, on both the server and the app.
- Report post-quantum key renewal as starting from the moment a session begins. A connection that requires it through the local API was sometimes refused because the status was still blank.
- Fix the Linux server service, which was not permitted to open ports below 1024. The disguised transports on port 443 and the VPN DNS relay on port 53 did not start when installed with `chimera-setup.sh`. Existing servers need the new `chimera-server.service`.
- Fix connecting on Windows: the tunnel adapter's MTU was read under the wrong property name, so setup always stopped with "MTU baseline unconfirmed".
- Fix the Windows kill switch refusing to start: filters read back from Windows carry an index marker, which was treated as tampering.
- Correct the documentation: on Windows the kill switch ends if the app crashes or is killed. On Linux it stays in place.
- Allow slow Windows machines more time for each network command while connecting.
- Build with Go 1.27.5 and update `golang.org/x/net` to v0.64.0, `github.com/andybalholm/brotli` to v1.2.7 and `github.com/klauspost/compress` to v1.20.2. This closes the six known vulnerabilities the new scan found reachable from the code (GO-2026-6859, 6865, 6888, 7038, 7051, 7052).
- Add a Qualification workflow: end-to-end VPN tests on Linux, server installation, the Windows installer and kill switch, native ARM64 tests, longer fuzzing and a vulnerability scan.

## 1.0.1

- First version whose packages are built from the corrected source. It includes the native qualification corrections listed below, which the original 1.0.0 packages in `Releases/v1.0.0` do not contain.
- Fix a ShellCheck failure in `tools/ci/check.sh` that stopped the Linux job before the native network tests.
- Read the version from `VERSION` in the Windows package check instead of a fixed number.

Code signing, native ARM64 acceptance and end-to-end VPN testing remain outstanding.

## 1.0.0 — R24 native qualification corrections (source)

- Correct the diagnostic export publication protocol for Windows: no replacement, native write-through move, file identity, flush and bounded readback.
- Correct the Genome boundary fixture to explicitly configure a burst that can exercise the original 128-byte hourly safety ceiling.
- Verify Windows credential DACLs with the production verifier rather than POSIX permission bits; isolate the no-owner admission test from the runner's installed WFP state.
- Keep Winsock RIO receivers alive on asynchronous UDP port-unreachable completion status, including a regression for the closed-relay case.
- Preserve the original R24 release folder until corrected source passes native qualification and the distributions have been rebuilt.

## 1.0.0 — R24 source publication

- Publish the complete R24 codebase for Windows and Linux clients, Linux server, independent core, transports, platform components and AmneziaWG adapter.
- Consolidate release engineering for AMD64/ARM64 applications and servers, complete source, SDK and offline developer kit.
- Correct Windows installer architecture selection, package inventory and release gate handling; prevent host-package side effects in scratch-root setup.
- Retain the supplied R24 Go implementation unchanged and preserve the licence/hash map and upstream notices.
- Add source architecture, release evidence, updated project documentation and original project graphics.

Native qualification, signing and binary publication are outstanding. See the [local evidence](docs/R24-LOCAL-QUALIFICATION.md) and [release qualification](docs/RELEASE-QUALIFICATION.md).
