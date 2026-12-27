# Netguard

Module `chimera.dev/netguard`: the Linux kill switch and route plan used by
the desktop app's full tunnel.

When a full tunnel starts, the adapter installs, in this order:

1. the nftables table `chimera_guard`, which drops anything that is not the
   tunnel itself or the tunnel's own transport to the server;
2. policy rules (priorities 11800, 11805 and 11810) and the routing table
   11806, which send all IPv4 traffic into the tunnel, and all IPv6 traffic if
   the profile carries it; otherwise the table in step 1 blocks IPv6. 11805
   refuses the server's own IPv6 address where no network leads to it, so that
   the tunnel is never sent into itself;
3. the VPN's DNS.

Disconnecting removes them in reverse. If the app is killed mid-session the
guard stays in place, so nothing leaks; the next connect replaces it, and
`sudo ./chimera recover` removes it while disconnected.

Chimera's Windows kill switch uses the Windows Filtering Platform
(`transport/platform/wfpguard`). `deploy/windows/` in this module holds an
experimental Windows Firewall lockdown and read-only preflight scripts for
test machines; they are not part of the release package.

Run `go test ./...` from this directory; tests that change real nftables
state need root and are skipped otherwise.
