# Chimera desktop app and server

This module builds the desktop app (`chimera`, `chimera.exe`), the server
(`cmd/chimera-server`) and their helper tools. The project overview is in the
repository [README](../../README.md).

## Desktop app

The app serves a private control page on the loopback address, protected by a
random token in the page address. On Windows it asks for administrator rights
(the tunnel adapter, routes and kill switch need them) and opens the page in
the browser. On Linux run it with `sudo` and open the address it prints.

Add a device profile under **Servers** and press **ON**. The profile from
`chimera-setup.sh` turns on everything by default: full tunnel with the kill
switch, VPN DNS, Autopilot with all its transports, Intelligence, and
post-quantum key renewal (a hybrid ML-KEM-768 + X25519 exchange inside the
tunnel that replaces the device's preshared key every 20 minutes; the page
shows when the key was last renewed). Saved
servers are kept in the user's configuration folder, next to Autopilot's
per-network memory: encrypted for the current user with DPAPI on Windows, and
in an owner-only file on Linux.

Windows needs `wintun.dll` beside `chimera.exe`; `Install-Chimera.cmd` fetches
the official signed copy and checks its hash.

If Chimera is killed during a full-tunnel session on Linux, the kill switch
keeps blocking traffic (nothing leaks). Connecting again clears it, or, while
disconnected, run `sudo ./chimera recover` to restore DNS, routes and normal
networking. **On Windows the kill switch ends with the app:** it protects while
Chimera runs, including when the connection drops, but if `chimera.exe` crashes
or is killed, Windows removes the block and traffic continues outside the VPN.

The 24-hour endurance test (**Diagnostics**) exports a ZIP with the raw
samples, a summary and `analysis.json`, the analyser's verdict on gaps,
outages, recovery times and latency.

## Server

Set servers up with `deploy/linux/chimera-setup.sh`, which installs this
binary as the `chimera-server` systemd service, opens the ports and writes the
device profiles. See [docs/SERVER-SETUP.md](../../docs/SERVER-SETUP.md).

## Offline enrolment (optional)

A device can create its own identity, so its private key never leaves it:

```sh
chimera ordinary-identity create --key-file PRIVATE_DIR/identity.key   # prints only the public key
chimera-server ordinary-add --config /etc/chimera/server.conf --output /etc/chimera/server-next.conf --peer 'PUBLIC_KEY@10.203.71.3'
chimera ordinary-profile --config PRIVATE_DIR/client.conf --private-key-file PRIVATE_DIR/identity.key \
  --server-public-key SERVER_PUBLIC_KEY --server-address 10.203.71.1/24 --client-address 10.203.71.3 --endpoint SERVER_IP:51820
```

`ordinary-add` and `ordinary-revoke` write a new server configuration for you
to review and switch to; they never change the running one.
`ordinary-audit --server SERVER_CONF --client CLIENT_CONF` checks a set of
profiles for consistency. These commands build plain direct profiles; `chimera-setup.sh add-client` is the
simpler way to get a full Autopilot profile with post-quantum renewal.

## Removing it

Linux server: `sudo bash chimera-setup.sh uninstall` (add `--purge` to delete
keys and profiles). Windows: `Uninstall-Chimera.ps1 -Inspect` lists what the
installer created; remove `C:\Program Files\Chimera` and the desktop shortcut.
