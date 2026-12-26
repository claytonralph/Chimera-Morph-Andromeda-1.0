# Testing Chimera on Windows

These checks cover what cannot be tested on Linux: the Windows kill switch
(WFP or the firewall lockdown), full tunnel, and Chimera Autopilot.

You need a server set up with `chimera-setup.sh` (full tunnel and Autopilot
are on by default) and its device profile. Run PowerShell **as
Administrator** for the firewall commands below.

## 1. Connect on an open network

1. Install or update with `Install-Chimera.cmd` (it asks for administrator rights),
   or run `chimera.exe` from an unpacked folder with `wintun.dll` beside it.
   Start Chimera, add the profile under **Servers**, press **ON**.
2. The home screen should say *Autopilot: connected over direct UDP — no
   interference detected*.
3. Open <https://dnsleaktest.com>. Only your server's address may appear.
4. Settings > Features: Intelligence, Autopilot, Kill switch (Windows),
   Post-quantum and Mobility show as active; QUIC / HTTP3 and TCP / TLS show
   as standby.
5. Within a minute the home screen shows *Post-quantum: on (ML-KEM-768 +
   X25519), key renewed just now*. Press **OFF** and **ON**: it connects at
   once with the renewed key (no "recovering").

## 2. Plain VPN blocked → QUIC

Simulate a censor that blocks plain VPN traffic:

```powershell
New-NetFirewallRule -DisplayName "censor-vpn" -Direction Outbound -Action Block -Protocol UDP -RemotePort 51820,4500,3478
```

Within about 20 seconds the home screen should change to *connected over
QUIC — plain VPN traffic is blocked on this network*. Browsing keeps working.

## 3. All UDP blocked → TLS on port 443

```powershell
New-NetFirewallRule -DisplayName "censor-udp" -Direction Outbound -Action Block -Protocol UDP -RemoteAddress <server IP>
```

Within about two minutes it should reach *connected over TLS on port 443*.

## 4. Network memory

Wait half a minute, press **OFF**, then **ON**. It should start directly on
TLS and connect within a few seconds.

If you can, also join another Wi-Fi (a phone hotspot will do) while connected.
Browsing should return by itself within about half a minute.

## 5. Kill switch

While connected, stop the server (`sudo systemctl stop chimera-server`).
Browsing must stop; nothing may leak. Start it again: Chimera recovers by
itself.

Then test a crash: while connected, end `chimera.exe` in Task Manager. Browsing
must **stay blocked**. Open Chimera again: it says that the internet is blocked.
Press **ON** and check that you are connected again. Repeat the crash and press
**Restore internet** instead: normal, unprotected internet returns.

If Chimera cannot be opened, run
`"C:\Program Files\Chimera\chimera.exe" recover` from an administrator terminal,
or restart Windows (choose Restart, not Shut down). Do this before deleting
Chimera, because the block outlives the app.

## 6. Kill timer (optional)

A censor that cuts every connection after a fixed time cannot be simulated
with Windows Firewall alone. On Linux it was tested with nftables (each flow
dropped 20 s after it started): Intelligence learned the timer after three
cuts and moved to a fresh connection every 11 s; 44 of 46 web requests
succeeded over 100 s.

## 7. Clean up

```powershell
Remove-NetFirewallRule -DisplayName "censor-vpn","censor-udp"
```

Within ten minutes Autopilot moves back to QUIC and then to direct UDP.
Press **OFF**: normal internet returns.

## What to send back if something fails

- the text on the home screen and a screenshot of Settings > Features,
- the log (Settings > Log, or `/api/logs`), lines that contain `Autopilot`,
  `kill switch` or `ERROR`.
