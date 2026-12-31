# Chimera desktop app and server

This module builds the desktop app (`chimera`, `chimera.exe`), the server
(`cmd/chimera-server`) and their helper tools. The project overview is in the
repository [README](../../README.md).

## Desktop app

The app serves a private control page on the loopback address, protected by a
random token in the page address. On Windows it asks for administrator rights
(the tunnel adapter, routes and kill switch need them) and opens the page in
the browser. On Android it is an app like any other. On a Mac it asks for the password and opens the page as well. On Linux run it with `sudo` and open the address it prints.

Under **Servers**, either import a device profile, or choose **Set up a new
server** and enter the address and password of a fresh Linux server: the app
installs Chimera there over SSH and adds the profile. Then press **ON**. The profile from
`chimera-setup.sh` turns on everything by default: full tunnel with the kill
switch, VPN DNS, Autopilot with all its transports, Intelligence, and
post-quantum key renewal (a hybrid ML-KEM-768 + X25519 exchange inside the
tunnel that replaces the device's preshared key every 20 minutes; the page
shows when the key was last renewed). Saved
servers are kept in the user's configuration folder, next to Autopilot's
per-network memory: encrypted for the current user with DPAPI on Windows, and
in an owner-only file on Linux and, for the administrator, on a Mac.

**Settings** can start Chimera with the computer (a scheduled task on Windows,
the systemd service `chimera-app` on Linux; the program has to be in a folder
only administrators can change), turn the VPN on when it starts, and [hide
traffic patterns](../../docs/TRAFFIC-HIDING.md). A Mac uses a launch daemon and
a copy of the program that only root can change. On Linux, `sudo ./chimera` prints
the page address of the app that is already running.

**A backup server** can take over when the chosen one stops answering: save at
least two servers and tick the box under **Settings**. The internet stays
blocked while the app moves, and the first page says which server is in use.

The server setup also works from a terminal. The password is read from
`CHIMERA_SSH_PASSWORD`; with `--key` it is the key's passphrase:

```sh
chimera setup-server --host 203.0.113.7 --device laptop --output laptop.conf
```

It first prints the server's key. If it is the right one, run it again with
`--fingerprint SHA256:…`.

Windows needs `wintun.dll` beside `chimera.exe`; `Install-Chimera.cmd` fetches
the official signed copy and checks its hash.

If Chimera crashes or is killed during a full-tunnel session, the kill switch
keeps blocking traffic, on Windows, Mac and Linux, so nothing leaks. Open Chimera
again and either press **ON** to reconnect or press **Restore internet** to
return to normal, unprotected networking. From a terminal, `sudo ./chimera
recover` (Linux), `sudo
/Applications/Chimera.app/Contents/MacOS/Chimera recover` (Mac) or `chimera.exe recover` as administrator (Windows) does the
same as Restore internet. Restarting the computer also removes the block.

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
keys and profiles). Windows app: close Chimera (**Settings > Quit Chimera**) and run
`Uninstall-Chimera.cmd` from the package. Saved servers and settings stay in
`%APPDATA%\Chimera`; delete that folder too if you do not need them any more.
Linux app: turn off **Start with the computer**, quit, and delete its folder and
`/root/.config/Chimera`.
