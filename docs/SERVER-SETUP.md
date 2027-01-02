# Chimera server: one-command setup

Set up a Chimera VPN server on a fresh Linux VPS with one command, then
connect from the Chimera app by pressing ON.

## What you need

- A Linux VPS with systemd and TUN enabled (Debian 11+, Ubuntu 20.04+,
  Fedora, Rocky/Alma 9 and similar; x86-64 or ARM64). Some providers have a
  "TUN/TAP" switch in their control panel.
- Root access (`sudo`).

To see first whether something on the server would clash, run
`sudo bash chimera-setup.sh check`. Before an install it changes nothing.

## The easy way: from the app

In Chimera 1.0.7 or newer, open **Servers > Set up a new server**, enter the
server's IP address and password, and press **Set up server**. The app connects over
SSH, shows the server's key for you to confirm, runs the steps below, and adds the
finished profile. Then press **ON**. On a server that already runs Chimera it installs
the current version if needed and adds this computer as another device. The password is
used for this and not stored. The user has to be `root` or allowed to use `sudo`.

The rest of this page is the same by hand.

## Install

Copy the server package to the VPS and run the setup script:

```sh
tar xzf chimera-server-*-linux-amd64.tar.gz
cd chimera-server-*-linux-amd64
sudo bash chimera-setup.sh
```

From a source checkout with Go 1.27.5 installed, the same command builds the
server first:

```sh
sudo bash deploy/linux/chimera-setup.sh
```

The script:

1. checks the server (systemd, TUN, iproute2, nftables; it installs
   nftables with apt or dnf if it is missing),
2. finds the server's public address (IPv4, plus IPv6 when it has one),
3. creates the server keys, the first device's keys and the server
   configuration, with every Chimera engine on, plus a private certificate
   authority for Autopilot (`/etc/chimera/autopilot`, root only) that gives
   the server and each device its own certificate,
4. opens UDP 51820 plus three spare ports, 4500, 3478 and one chosen at random
   for this server, which are
   redirected to 51820 (a spare port that another service already uses is
   skipped), and the Chimera Autopilot transports: QUIC on UDP 8443, HTTP/3
   on UDP 443 and padded TLS on TCP 443, all three disguised as an ordinary
   website (see "Website disguise" below),
5. turns on full tunnel: forwarding and NAT from the tunnel to the
   server's internet interface (IPv6 too, when the server has it), and a DNS relay on the tunnel address
   10.203.71.1,
6. turns on post-quantum protection: every device gets its own random
   256-bit preshared key, and the server answers the hybrid ML-KEM-768 +
   X25519 key renewal on 10.203.71.1:51831, reachable only inside the
   tunnel (nothing to open in a cloud firewall),
7. turns on AmneziaWG obfuscation with values random to this server (see
   "AmneziaWG obfuscation" below),
8. installs and starts the `chimera-server` systemd service,
9. prints the device profile. For a phone, see the [Android guide](ANDROID.md).

At the end you see something like:

```
----- Chimera profile: client1 -----
[Interface]
PrivateKey = …
Address = 10.203.71.2/24
MTU = 1420
DNS = 10.203.71.1
ChimeraAutopilot = on
AutopilotServerName = 203.0.113.7
AutopilotCA = …
AutopilotCert = …
AutopilotKey = …
AutopilotQUIC = 203.0.113.7:8443
AutopilotHTTP3 = 203.0.113.7:443
AutopilotTLS = 203.0.113.7:443

[Peer]
PublicKey = …
Endpoint = 203.0.113.7:51820
EndpointPool = 203.0.113.7:4500,203.0.113.7:3478,203.0.113.7:20001
AllowedIPs = 0.0.0.0/0
PersistentKeepalive = 25
----- end of profile -----
```

On your computer, open Chimera, go to **Servers**, add this profile and
press **ON**.

**Full tunnel and kill switch.** With this profile all of the device's
internet traffic and its DNS go through Chimera. While the tunnel is on, the
app blocks every other path (nftables on Linux; on Windows the installed
firewall lockdown, or Chimera's own WFP filters when the app runs without
the installer). If the tunnel drops, the internet stays blocked until the
tunnel is back or you press **OFF**. The same
holds for IPv6: it goes through the tunnel, or it is blocked. See "IPv6" below.

**Chimera Autopilot and Intelligence.** The app chooses the transport by
itself. Chimera Intelligence watches what happens to the tunnel (which
transports connect, how long connections live before they are cut, the loss
and round-trip time of a small probe every two seconds, TLS resets) and reads
the adversary from it: a blocked port, plain VPN traffic being recognised,
QUIC blocked, all UDP blocked, TLS interference, throttling, a network that
cuts every connection after a fixed time, or the server being unreachable.
Each reading comes with a confidence and the evidence behind it. Autopilot
then acts on it:

- tries the spare ports before leaving direct UDP;
- **races** the disguised transports (QUIC, HTTP/3, padded TLS) at the same
  time and keeps the first that connects, instead of trying them one by one;
- runs **active checks** after a failure: is this device's own network up,
  and does a plain TCP connection to the server open? That separates "your
  Wi-Fi dropped" (nothing is held against any transport), "the server's
  address is blocked", "TLS is being cut" and "traffic inside the
  connection is being inspected";
- keeps a **warm standby**: every few minutes it quietly checks that the
  next-best transport still connects;
- moves to a fresh connection just before a learned kill timer fires, and
  every now and then skips one move on purpose to check the timer is real
  (dropping it if the connection survives);
- leaves a throttled transport for a better one;
- turns Morph's shape and timing variation up while an adversary is active;
- randomises its own timing (rotations, probes, retries, checks), so Chimera
  itself forms no regular pattern a censor could learn.

It notices a block within about 20 seconds, usually sooner, tries the faster
transports again after ten stable minutes, notices when the device joins
another network, and remembers per network what it learned
(the file stores only salted hashes and counts) so the next connection starts
on what works. The tunnel, full tunnel and kill switch stay up throughout.
The home screen and Settings > Features show what it thinks and does.

**Failover needs no setup.** `EndpointPool` lists the spare ports, and the
server's IPv6 address if it has one. If the network you are on blocks the main port, or the
server's IPv4 route fails, the app switches to a spare endpoint by itself.
It keeps the switch only after an authenticated handshake confirms it.

If your provider has its own firewall (AWS security groups, a cloud
firewall, etc.), allow the same ports there: UDP 51820, 4500, 3478, the random spare port that the setup prints, 8443
and 443, and TCP 443. The script cannot change those.

## More devices

Give every device its own profile:

```sh
sudo bash chimera-setup.sh add-client laptop
sudo bash chimera-setup.sh add-client phone
```

Each command enrols the new device, restarts the service (connected devices
reconnect within seconds) and prints the new profile. Profiles are kept in
`/etc/chimera/clients/` and are readable by root only. To print one again:

```sh
sudo bash chimera-setup.sh show-client laptop
```


To see the devices of a server, or to remove one:

```sh
sudo bash chimera-setup.sh list-clients
sudo bash chimera-setup.sh remove-client NAME
```

A removed device can no longer connect, and the others are interrupted for a few
seconds. The app does the same under **Servers > Set up a new server, or manage
its devices > Show its devices**.

## Ads and trackers

Each device decides for itself, with the switch **Block ads and trackers** in
its settings. The server then answers that device's questions for the names of
known ad and tracking services with "no such name". It fetches the
[StevenBlack list](https://github.com/StevenBlack/hosts) from GitHub once a day,
and only if a device wants it, and keeps a copy in `/var/lib/chimera/blocklist`.
Nothing is written down about who asked for what.

## Two servers in a row

Set up Chimera on two servers, best from two different companies, and save both
in the app. Select the one to go through first, and choose the other under
**Settings > Two servers in a row**. The servers need no settings for it and do
not know of each other. The second server needs an IPv4 address, and the first
one's provider must let UDP out.

## Next to Docker, Amnezia, a website or a firewall

A fresh VPS is the simplest, but Chimera can share one:

- **Ports in use stay with whoever has them.** If a website has TCP 443, or a
  container such as Amnezia's publishes one of Chimera's ports, setup says so and
  takes another port. The profile names the ports that were chosen. Strict
  networks may let only port 443 through, so leave it free if you can.
- **Firewalls get an exception for the tunnel only.** ufw and Docker refuse
  forwarded traffic by default, and firewalld does too: devices would connect
  but no website would open. While the service runs, rules marked `chimera` let
  the tunnel's traffic pass. Nothing else in those firewalls is changed.
- **Forwarding stays on** when the service stops, if Docker or another VPN on the
  server uses it.
- A firewall of your own in nftables that drops forwarded traffic is not changed.
  `check` names it and prints the two rules to add.

## When something does not work

```sh
sudo bash chimera-setup.sh check
```

This checks the service, its ports, the server's own internet and DNS, forwarding,
other firewalls, and whether traffic from outside arrives at all, and says what to
do about each problem. `check --fix` writes the service and firewall settings again
and restarts the service; keys and profiles stay.

The app says it too: "Connected, but no internet" means that the server answers but
does not pass traffic on. To find out, the app asks through the tunnel, every ten to
fifteen minutes, whether 1.1.1.1, 8.8.8.8 or 9.9.9.9 accepts a connection, and
whether the server can look up one name. It sends no other data.

## Updating the server

Copy the new server package to the server, unpack it, and run in its folder:

```sh
sudo bash chimera-setup.sh update
```

Keys, ports and profiles stay, so devices need nothing. If the new version does not
start, the previous one is put back.

## Several addresses (IP hopping)

If a network blocks the server's address, no port or transport on it helps.
Many providers rent out a second IPv4 address for the same server. Once it is set
up there, tell Chimera about it:

```bash
sudo bash chimera-setup.sh add-address 203.0.113.8
sudo bash chimera-setup.sh show-client client1
```

Import each device's updated profile again. The app then keeps tunnels ready on
both addresses and moves over by itself. An address from another range than the
first is better: blocks often cover a whole range. Allow the same ports for the
new address in the provider's firewall.

## IPv6

When the server has a public IPv6 address, setup uses it twice:

- **Inside the tunnel.** Every device gets a private IPv6 address besides
  10.203.71.x, and reaches the IPv6 internet through the server. Websites see
  the server's address.
- **To reach the server.** The profile lists the server's IPv6 address as well.
  The app moves between IPv4 and IPv6 by itself when one of them stops
  working, and connects on networks that have IPv6 only.

An existing server gets this with `update`, or later with:

```sh
sudo bash chimera-setup.sh enable-ipv6
sudo bash chimera-setup.sh show-client laptop
```

A device needs app 1.0.8 or newer and its new profile. With an older profile
everything goes on as before: IPv4 through the tunnel, IPv6 blocked. The app's
first page says which of the two applies.

Good to know:

- Websites that offer both are mostly still opened over IPv4. Systems prefer it
  over a private IPv6 address.
- Allow the same ports for IPv6 in the provider's firewall; many providers keep
  separate rules for it.
- Setup still needs a public IPv4 address. A server with IPv6 only does not work.
- `--no-ipv6` at install leaves IPv6 off, and devices block it.

## Options

| Option | Default | Meaning |
|---|---|---|
| `--port N` | 51820 | main UDP port |
| `--spare-ports "A B"` | `"4500 3478"` and a random one | spare UDP ports redirected to the main port (use `""` for none) |
| `--extra-addresses "IP IP"` | none | up to two more public IPv4 addresses of this server |
| `--endpoint HOST` | detected | address the devices connect to: an IP, or a DNS name (a DNS name gets no spare-endpoint list; point the name at a new address instead) |
| `--client NAME` | client1 | name of the first device |
| `--binary PATH` | package or source build | use a specific chimera-server binary |
| `--no-firewall` | off | do not open ports; you manage the firewall yourself |
| `--split-tunnel` | off | devices reach only the server (AllowedIPs 10.203.71.1/32): no forwarding, NAT or VPN DNS |
| `--no-ipv6` | off | carry IPv4 only; IPv6 is blocked on the devices |
| `--no-autopilot` | off | direct UDP and spare ports only; no QUIC, HTTP/3 or TLS listeners and no certificates |
| `--domain NAME` | none | a domain that points at the server: the website certificate and site are named after it, and devices send it as the server name (without it they send none) |
| `--site-dir DIR` | `/etc/chimera/site` | folder of the website's files |
| `--no-disguise` | off | the older Autopilot carriers that demand a client certificate (easy for a censor to spot) |
| `--no-obfuscation` | off | no AmneziaWG obfuscation: direct UDP traffic looks like WireGuard |

Autopilot needs a literal IPv4 endpoint; with a DNS-name `--endpoint` it
stays off. A spare port cannot be 8443 or 443 while Autopilot is on.

The internet interface is taken from the server's default route. If the
server has none, or more than one, set it with `CHIMERA_EGRESS=eth0`.
`add-client` keeps the mode chosen at install time.

## Intelligence round 4

Four more things the app now does by itself, all reported in plain words in
its status line:

- **Picks transports by their odds, not just their average.** When it has a
  choice (a failover race, a periodic retry, a standby check), it draws each
  transport's chance of success from what it knows. Transports it knows
  little about still get tried, and over time it learns which working
  transport is really best on each network.
- **Notices speed caps.** It measures real download throughput. A download
  held to a flat ceiling far below what the same transport has carried on
  this network, with queues building behind the limit, reads as a speed cap,
  and it moves to a transport the cap does not catch. If every transport is
  held to the same ceiling, the network itself is slow and it stays put.
- **Notices slow decline.** Round trips or loss creeping up over a few
  minutes make it check the next transport early, before anything breaks.
- **Evolves its traffic shape.** When the network seems to classify traffic
  (inspection, or throttling that no speed cap explains), Morph's padding and
  timing become a small population of variants. Variants that keep
  connections alive longest are kept and mutated, the rest are dropped, and
  the results are remembered per network. All of this is on the sending side
  and needs nothing from the server.

## Website disguise

To anyone who is not one of your devices, the Autopilot ports are an
ordinary website: TCP 443 serves it over HTTPS (HTTP/2 and HTTP/1.1), and
UDP 443 and UDP 8443 serve it over HTTP/3. Check it from any computer:
`curl -k https://YOUR-SERVER/`.

- **Certificate:** self-signed and named after the machine (or your
  `--domain`), like the certificate a fresh web-server install makes. It
  does not mention Chimera.
- **Pages:** a small site generated for this server, different on every
  install, in `/etc/chimera/site`. Replace them with your own static files
  whenever you like (keep an `index.html`). No restart is needed.
- **Devices:** they connect like a browser. On TCP 443 the handshake is
  Chrome's, byte for byte (JA4 `t13i1515h2_8daaf6152771_d8a2da3f94cd`,
  Chrome 133–144's fingerprint, as for a bare IP address). They send no
  server name (or your domain), offer the usual web protocols and present
  no client certificate. Any number of your devices can use the TLS
  fallback at once. Only once the encrypted connection is up does a device prove
  who it is, by signing a value tied to that exact connection with its own
  device key. A signature from one connection is worthless on any other, so
  replaying recorded traffic proves nothing.
- **Visitors and censors:** anything that is not a valid proof gets the
  website: a browser, a crawler, a probe sending junk, or a replay. Plain
  HTTP sent to port 443 gets the same 400 answer as from any Go web server.

A server installed before the disguise existed (or with `--no-disguise`)
gets it in place, keeping every device certificate:

```sh
sudo bash chimera-setup.sh enable-disguise        # optional: --domain NAME
sudo bash chimera-setup.sh show-client client1    # import each updated profile again
```

What this does not hide: the handshake fingerprint of the QUIC and HTTP/3
transports (Go's QUIC library, not Chrome's; only TCP 443 copies Chrome),
the fact that the Chrome version copied is from early to mid 2026 rather
than the very latest, and the traffic pattern of a long-lived connection.
Padded TLS and Morph reduce the last.

## AmneziaWG obfuscation

Plain WireGuard is easy to recognise on the wire: every packet starts with
its message type (1, 2, 3 or 4) and the handshake messages always have the
same sizes (148 and 92 bytes). Setup turns on AmneziaWG's obfuscation with
values chosen at random for each server:

- **Junk:** before each handshake a device sends a few packets of random
  bytes and random size (`Jc`, `Jmin`, `Jmax`).
- **Handshake padding:** the handshake messages get random padding
  (`S1`, `S2`, `S3`), so their sizes are different on every server.
- **Headers:** each message type starts with a random value from its own
  range (`H1` to `H4`) in place of 1, 2, 3 and 4.
- **Data padding:** every data packet, keepalives included, starts with
  16 to 40 random bytes (`S4`). A keepalive is no longer WireGuard's
  telltale 32-byte packet.
- **Header protection (AmneziaWG 2.0):** with a random 256-bit key
  (`HeaderProtectionKey`), each handshake message after its padding, and
  each data packet's header (type, receiver and counter), is encrypted with
  ChaCha20, using the first 12 random padding bytes as the nonce. No field
  of a packet is readable on the wire. (This is why `S1` to `S4` are at
  least 12.)

The server and its devices share the values (`/etc/chimera/obfuscation.conf`,
root only); every profile setup prints carries them. The server ignores
plain WireGuard, so a censor probing it with a standard WireGuard handshake
gets no answer. Because of the data padding, obfuscated profiles use an MTU
of 1380 (1420 without obfuscation), so full-size packets still fit a
1500-byte path. The QUIC, HTTP/3 and TLS transports carry the same
obfuscated packets inside.

A server installed before this existed (or with `--no-obfuscation`) gets it
with one command. Devices with an old profile cannot connect afterwards,
so import each updated profile:

```sh
sudo bash chimera-setup.sh enable-obfuscation
sudo bash chimera-setup.sh show-client client1    # import each updated profile again
```

What this does not hide: all keepalives of one server have the same size
(32 bytes plus that server's `S4`), and the traffic pattern of a long-lived
connection. Morph's padding and timing reduce the second.

## Status and removal

```sh
sudo bash chimera-setup.sh status
sudo journalctl -u chimera-server -f
sudo bash chimera-setup.sh uninstall           # keeps keys and profiles
sudo bash chimera-setup.sh uninstall --purge   # deletes keys and profiles too
```

## What it changes on the server

Only Chimera's own resources are created, and `uninstall` removes them all:

- `/usr/local/sbin/chimera-server`
- `/etc/systemd/system/chimera-server.service` plus the drop-in
  `chimera-server.service.d/10-chimera-setup.conf`
- `/etc/chimera/` (server configuration, setup settings, the firewall rule
  file, device profiles, the AmneziaWG obfuscation values, `autopilot/` with
  the Autopilot CA key, the website certificate and the list of device
  certificate pins, and `site/` with the website's pages)
- the nftables table `inet chimera_setup`. The service loads it when it
  starts and deletes it when it stops.
- rules with the comment `chimera` in iptables, for the ports and the tunnel,
  while the service runs. When ufw or firewalld is active, the ports are allowed
  there too, and firewalld trusts the tunnel interface. `uninstall` removes
  exactly what setup added; rules that were there before stay. On a server first
  installed with 1.0.5 or older, a rule for TCP 443 stays too, because those
  versions did not note whether it was there before.

- in full-tunnel mode, the nftables table `inet chimera_ordinary_gateway`
  (NAT and forwarding for the tunnel network only; private and special-use
  destinations stay blocked) and IPv4 forwarding. The server creates them
  when it starts and removes them when it stops; a stale table left by a
  crash is deleted before the next start. After a crash, IPv4 forwarding
  can stay on until the next clean start or stop.

In split-tunnel mode the server leaves IP forwarding, NAT, DNS and the
default route alone.

## Building the server package

```sh
go mod download all
python3 -B tools/prepare_awg.py
python3 -B tools/prepare_quic.py
tools/ci/package-server.sh dist amd64     # or arm64
```

This produces `dist/chimera-server-<version>-linux-<arch>.tar.gz` with the
binary, the setup script, the systemd unit, this README, the licence files
and `SHA256SUMS.txt`. Before using the binary, the setup script checks it
against `SHA256SUMS.txt`.
