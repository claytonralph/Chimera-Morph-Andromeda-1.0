// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// WindowsServerRoutes keeps the host routes to the VPN server on the physical
// network the device is using. They are pinned when the full tunnel starts;
// after joining another Wi-Fi they would still point at the old router.
type WindowsServerRoutes struct {
	servers  []netip.Addr
	ipv6     bool
	original WindowsPhysicalPath
	current  WindowsPhysicalPath
	router   WindowsPhysicalPath // the default route when they were made
}

// NewWindowsServerRoutes describes the routes ConfigureWindowsProtectedIPv4
// installed for this plan, while the device's default route was router.
func NewWindowsServerRoutes(p WindowsProtectedIPv4Plan, router WindowsPhysicalPath) *WindowsServerRoutes {
	return newWindowsServerRoutes(p.Endpoints, false, p.Physical, router)
}

// NewWindowsServerRoutes6 is the same for the server's IPv6 addresses.
func NewWindowsServerRoutes6(p WindowsProtectedIPv4Plan, router WindowsPhysicalPath) *WindowsServerRoutes {
	return newWindowsServerRoutes(p.Endpoints, true, p.Physical6, router)
}

func newWindowsServerRoutes(endpoints []WindowsTransportEndpoint, ipv6 bool, physical, router WindowsPhysicalPath) *WindowsServerRoutes {
	r := &WindowsServerRoutes{ipv6: ipv6, original: physical, current: physical, router: router}
	seen := map[netip.Addr]bool{}
	for _, e := range endpoints {
		if e.IP.Is6() == ipv6 && !seen[e.IP] {
			seen[e.IP] = true
			r.servers = append(r.servers, e.IP)
		}
	}
	return r
}

// Current is the physical path the routes use.
func (r *WindowsServerRoutes) Current() WindowsPhysicalPath { return r.current }

// Target is the path to the server while the device's default route is the
// given one. A server that was not behind the default router to begin with (on
// the same local network, or with a route of its own) stays where it was until
// that router changes.
func (r *WindowsServerRoutes) Target(router WindowsPhysicalPath) WindowsPhysicalPath {
	if router.Index == r.router.Index && router.NextHop == r.router.NextHop {
		return r.original
	}
	return router
}

// Move points the server routes at another physical path. The kill switch is
// not touched: it permits the server by address, whatever the interface. A
// failure leaves Current unchanged, so the caller can try again.
func (r *WindowsServerRoutes) Move(to WindowsPhysicalPath, run WindowsRunner) error {
	if to == r.current || len(r.servers) == 0 {
		r.current = to
		return nil
	}
	if to != r.original && (to.Index == 0 || !to.NextHop.IsValid() || to.NextHop.Is6() != r.ipv6 || to.NextHop.IsUnspecified()) {
		return errors.New("new physical path unconfirmed")
	}
	out, err := run(windowsServerRoutesScript(r.servers, r.original, r.current, to))
	if err != nil {
		return err
	}
	if strings.TrimSpace(out) != "MOVED" {
		return errors.New("server route move unconfirmed")
	}
	r.current = to
	return nil
}

// Restore puts the routes back where the full tunnel's own cleanup expects
// them, or removes them if that network is gone.
func (r *WindowsServerRoutes) Restore(run WindowsRunner) error {
	if r.current == r.original || len(r.servers) == 0 {
		r.current = r.original
		return nil
	}
	out, err := run(windowsServerRoutesScript(r.servers, r.original, r.current, WindowsPhysicalPath{}))
	if err == nil && strings.TrimSpace(out) != "MOVED" {
		err = errors.New("server route removal unconfirmed")
	}
	if err == nil {
		r.current = r.original
	}
	return err
}

// windowsServerRoutesScript replaces Chimera's own host routes. A route to a
// server that Chimera did not make (another router, interface or metric) is
// never removed. With no target, the routes are only removed.
func windowsServerRoutesScript(servers []netip.Addr, original, current, to WindowsPhysicalPath) string {
	quoted := make([]string, len(servers))
	for i, s := range servers {
		quoted[i] = "'" + netip.PrefixFrom(s, s.BitLen()).String() + "'"
	}
	hop := ""
	if to.Index != 0 {
		hop = to.NextHop.String()
	}
	return fmt.Sprintf(`$own = @('%d|%s','%d|%s'); $index = %d; $hop = '%s';
foreach ($prefix in @(%s)) {
    $there = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq $prefix });
    $have = $false;
    foreach ($r in $there) {
        if ($hop -and $r.InterfaceIndex -eq $index -and $r.NextHop -eq $hop) { $have = $true; continue };
        if ($r.RouteMetric -ne 5 -or $own -notcontains ('' + $r.InterfaceIndex + '|' + $r.NextHop)) { throw 'A route to the server belongs to something else' };
    };
    if ($hop -and -not $have) { New-NetRoute -InterfaceIndex $index -DestinationPrefix $prefix -NextHop $hop -PolicyStore ActiveStore -RouteMetric 5 -ErrorAction Stop | Out-Null };
    foreach ($r in $there) {
        if ($hop -and $r.InterfaceIndex -eq $index -and $r.NextHop -eq $hop) { continue };
        $r | Remove-NetRoute -Confirm:$false -ErrorAction Stop
    };
    $now = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq $prefix });
    if ($hop) { if ($now.Count -ne 1 -or $now[0].InterfaceIndex -ne $index -or $now[0].NextHop -ne $hop) { throw 'Server route readback unconfirmed' } }
    elseif ($now.Count -ne 0) { throw 'Server route removal unconfirmed' }
};
Write-Output 'MOVED'`, original.Index, original.NextHop, current.Index, current.NextHop, to.Index, hop, strings.Join(quoted, ","))
}
