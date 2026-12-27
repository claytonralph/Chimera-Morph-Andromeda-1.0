// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

// WindowsTransportEndpoint is one outer transport destination that must stay
// reachable on the physical network while the full tunnel is active.
type WindowsTransportEndpoint struct {
	IP       netip.Addr
	Protocol string // "udp" or "tcp"
	Port     uint16
}

// WindowsPhysicalPath is the native route the outer transport used before the
// tunnel took the IPv4 default. It is read back from the host, never guessed.
type WindowsPhysicalPath struct {
	Alias   string
	NextHop netip.Addr
	Index   uint32
}

// WindowsProtectedIPv4Plan describes one protected full-tunnel lifetime.
// Guard: the persistent Defender Firewall lockdown (Set-ChimeraLockdown.ps1).
// Routes: a pinned host route per endpoint via the physical path, then the
// two IPv4 half-default routes on the tunnel. DNS: the profile servers on the
// tunnel adapter. IPv6 gets the same half-default routes when the plan says so;
// otherwise it has no route and is blocked by the guard's default.
type WindowsProtectedIPv4Plan struct {
	TunnelAlias string
	// Physical is the way to the server's IPv4 addresses, Physical6 to its
	// IPv6 ones. Either is zero when this network has none; the addresses stay
	// permitted, so that they work once the device has such a network.
	Physical       WindowsPhysicalPath
	Physical6      WindowsPhysicalPath
	IPv6           bool   // IPv6 goes through the tunnel too; otherwise it is blocked
	Program        string // absolute path of the process that sends transport packets
	LockdownScript string // absolute path of Set-ChimeraLockdown.ps1 (script guard only)
	Endpoints      []WindowsTransportEndpoint
	DNS            []netip.Addr
	// Guard, when set, is the caller-owned kill switch (Chimera's WFP filter
	// session) and replaces the Windows Firewall lockdown script. It is
	// applied before any route or DNS change and released after them.
	Guard *ProtectedIPv4Stage
}

var (
	windowsHalfDefaults  = []string{"0.0.0.0/1", "128.0.0.0/1"}
	windowsHalfDefaults6 = []string{"::/1", "8000::/1"}
)

func (p WindowsPhysicalPath) valid(ipv6 bool) bool {
	return validWindowsAlias(p.Alias) && p.Index != 0 && p.NextHop.IsValid() && p.NextHop.Is6() == ipv6 && p.NextHop.Zone() == ""
}

// ValidateWindowsProtectedIPv4Plan rejects anything the native scripts would
// refuse, before any host state is touched.
func ValidateWindowsProtectedIPv4Plan(p WindowsProtectedIPv4Plan) error {
	if !validWindowsAlias(p.TunnelAlias) || strings.EqualFold(p.TunnelAlias, p.Physical.Alias) || strings.EqualFold(p.TunnelAlias, p.Physical6.Alias) {
		return errors.New("distinct tunnel and physical interface aliases required")
	}
	none := WindowsPhysicalPath{}
	if p.Physical == none && p.Physical6 == none || p.Physical != none && !p.Physical.valid(false) || p.Physical6 != none && !p.Physical6.valid(true) {
		return errors.New("physical path unconfirmed")
	}
	if p.Guard == nil && (p.Physical == none || p.Physical6 != none || p.IPv6) {
		return errors.New("the Windows Firewall lockdown script supports IPv4 only")
	}
	if !windowsAbsolute(p.Program) {
		return errors.New("absolute transport program path required")
	}
	if p.Guard == nil && !windowsAbsolute(p.LockdownScript) {
		return errors.New("absolute lockdown script path required when no kill-switch guard is supplied")
	}
	if p.Guard != nil && (p.Guard.Apply == nil || p.Guard.Verify == nil) {
		return errors.New("kill-switch guard must apply and verify")
	}
	if len(p.Endpoints) < 1 || len(p.Endpoints) > maxTransportEndpoints {
		return fmt.Errorf("full tunnel requires 1 to %d transport endpoints", maxTransportEndpoints)
	}
	seen := map[string]bool{}
	for _, e := range p.Endpoints {
		if !e.IP.IsGlobalUnicast() || e.IP.Is4In6() || e.IP.Zone() != "" || e.IP.Is6() && p.Guard == nil {
			return fmt.Errorf("transport endpoint %s is not a supported unicast address", e.IP)
		}
		if e.Port == 0 || (e.Protocol != "udp" && e.Protocol != "tcp") {
			return fmt.Errorf("invalid transport endpoint %s/%s/%d", e.IP, e.Protocol, e.Port)
		}
		k := e.IP.String() + "," + e.Protocol + "," + strconv.Itoa(int(e.Port))
		if seen[k] {
			return errors.New("duplicate transport endpoint")
		}
		seen[k] = true
	}
	if len(p.DNS) > 4 {
		return errors.New("at most four VPN DNS servers on Windows")
	}
	for _, d := range p.DNS {
		if !d.Is4() || d.IsUnspecified() || d.IsLoopback() || d.IsMulticast() {
			return fmt.Errorf("VPN DNS server %s must be a unicast IPv4 address", d)
		}
	}
	return nil
}

func validWindowsAlias(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == '\'' || r == '"' || r == '`' || r == '$' || r == 0x7f {
			return false
		}
	}
	return true
}

func windowsAbsolute(p string) bool {
	return len(p) > 3 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		!strings.ContainsAny(p, "\x00\r\n'`$\"")
}

// WindowsPhysicalPathScript reads the route Windows would use for the endpoint
// right now. Output: "PATH:<alias>|<nexthop>|<ifindex>".
func WindowsPhysicalPathScript(endpoint netip.Addr) string {
	return fmt.Sprintf(`$r = @(Find-NetRoute -RemoteIPAddress '%s' -ErrorAction Stop | Where-Object { $_.NextHop -and $_.DestinationPrefix });
if ($r.Count -lt 1) { throw 'No physical route to transport endpoint' };
$route = $r[0]; $a = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex -ErrorAction Stop;
Write-Output ('PATH:' + $a.Name + '|' + $route.NextHop + '|' + $route.InterfaceIndex)`, endpoint)
}

// ParseWindowsPhysicalPath parses WindowsPhysicalPathScript output.
func ParseWindowsPhysicalPath(out string) (WindowsPhysicalPath, error) {
	p, err := parseWindowsPhysicalPath(out)
	if err == nil && (!p.NextHop.Is4() || p.NextHop.IsUnspecified()) {
		return WindowsPhysicalPath{}, errors.New("physical route has no IPv4 gateway (on-link endpoints are unsupported)")
	}
	return p, err
}

// ParseWindowsPhysicalPath6 is the same for an IPv6 endpoint. Its router is
// usually a link-local address; the interface index already says on which link.
func ParseWindowsPhysicalPath6(out string) (WindowsPhysicalPath, error) {
	p, err := parseWindowsPhysicalPath(out)
	if err == nil {
		p.NextHop = p.NextHop.WithZone("")
		if !p.NextHop.Is6() || p.NextHop.IsUnspecified() {
			return WindowsPhysicalPath{}, errors.New("physical route has no IPv6 gateway")
		}
	}
	return p, err
}

func parseWindowsPhysicalPath(out string) (WindowsPhysicalPath, error) {
	raw, ok := strings.CutPrefix(strings.TrimSpace(out), "PATH:")
	parts := strings.Split(raw, "|")
	if !ok || len(parts) != 3 {
		return WindowsPhysicalPath{}, errors.New("unexpected physical route readback")
	}
	hop, err := netip.ParseAddr(parts[1])
	if err != nil {
		return WindowsPhysicalPath{}, errors.New("unexpected physical route readback")
	}
	idx, err := strconv.ParseUint(parts[2], 10, 32)
	if err != nil || idx == 0 {
		return WindowsPhysicalPath{}, errors.New("invalid physical interface index")
	}
	return WindowsPhysicalPath{Alias: parts[0], NextHop: hop, Index: uint32(idx)}, nil
}

// WindowsLockdownStateScript reports whether a lockdown checkpoint is present
// (for example after a crash, since the barrier deliberately persists).
const WindowsLockdownStateScript = `if (Test-Path -LiteralPath (Join-Path $env:ProgramData 'Chimera\WinProtect\firewall-state.json') -PathType Leaf) { Write-Output 'PRESENT' } else { Write-Output 'ABSENT' }`

// WindowsLockdownCommand builds a PowerShell command that invokes the lockdown
// script and converts its non-zero exit into a terminating error.
func WindowsLockdownCommand(script, action string, args ...string) string {
	cmd := "& " + quotePowerShell(script) + " -Action " + action
	for _, a := range args {
		cmd += " " + a
	}
	return cmd + `; if ($LASTEXITCODE -ne 0) { throw ('Chimera lockdown ` + action + ` failed with exit ' + $LASTEXITCODE) }`
}

// windowsLockdownState reads an exact checkpoint marker. Unexpected output
// is not evidence that the previous firewall owner has released protection.
func windowsLockdownState(run WindowsRunner) (bool, error) {
	out, err := run(WindowsLockdownStateScript)
	if err != nil {
		return false, err
	}
	switch strings.TrimSpace(out) {
	case "ABSENT":
		return false, nil
	case "PRESENT":
		return true, nil
	default:
		return false, errors.New("Windows lockdown checkpoint state unconfirmed")
	}
}

// ClearStaleWindowsLockdown retains its historical signature, but a checkpoint
// without a verified owner is not safe to remove automatically. A pre-existing
// barrier requires recovery by its authorised owner before a new session.
func ClearStaleWindowsLockdown(script string, run WindowsRunner) (bool, error) {
	if run == nil || !windowsAbsolute(script) {
		return false, errors.New("lockdown runner unavailable")
	}
	present, err := windowsLockdownState(run)
	if err != nil {
		return false, err
	}
	if present {
		return false, errors.New("existing Windows lockdown requires authorised ownership recovery")
	}
	return false, nil
}

// ConfigureWindowsProtectedIPv4 owns the Windows full tunnel through
// ConfigureProtectedIPv4: the firewall barrier is installed and read back
// before any route or DNS change, and is only released after both are
// restored. setup and undo are separate runners so cancellation of a connect
// can never cancel compensation.
func ConfigureWindowsProtectedIPv4(ctx context.Context, p WindowsProtectedIPv4Plan, setup, undo WindowsRunner) (func() error, error) {
	if err := ValidateWindowsProtectedIPv4Plan(p); err != nil {
		return nil, err
	}
	if setup == nil || undo == nil {
		return nil, errors.New("native runner unavailable")
	}
	if ctx == nil {
		return nil, errors.New("protected IPv4 context required")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	// Never claim an existing or unreadable protection checkpoint.
	if p.Guard == nil {
		if _, err := ClearStaleWindowsLockdown(p.LockdownScript, setup); err != nil {
			return nil, err
		}
	}
	tunnel := quotePowerShell(p.TunnelAlias)
	physical := quotePowerShell(p.Physical.Alias)
	var allow []string
	for _, e := range p.Endpoints {
		allow = append(allow, quotePowerShell(fmt.Sprintf("%s,%s,%d", e.IP, strings.ToUpper(e.Protocol), e.Port)))
	}
	verifyGuard := func(context.Context) error {
		_, err := setup(WindowsLockdownCommand(p.LockdownScript, "Verify", "-TunnelAlias", tunnel))
		return err
	}
	guard := ProtectedIPv4Stage{
		Apply: func(context.Context) (func() error, error) {
			remove := func() error {
				_, err := undo(WindowsLockdownCommand(p.LockdownScript, "Remove", "-IUnderstandThisBlocksHostNetwork"))
				return err
			}
			_, err := setup(WindowsLockdownCommand(p.LockdownScript, "Install",
				"-TunnelAlias", tunnel, "-PhysicalAlias", physical,
				"-TransportProgram", quotePowerShell(p.Program),
				"-EndpointAllowlist", strings.Join(allow, ","),
				"-IUnderstandThisBlocksHostNetwork"))
			if err != nil {
				// A failed installation with a checkpoint has uncertain ownership.
				// Do not remove protection that another session may own.
				present, stateErr := windowsLockdownState(undo)
				if stateErr != nil || present {
					return nil, errors.Join(err, stateErr)
				}
				return func() error { return nil }, err
			}
			return remove, nil
		},
		Verify: verifyGuard,
	}

	type ownedRoute struct{ iface, prefix, hop string }
	var routes []ownedRoute
	pinned := map[netip.Addr]bool{}
	for _, e := range p.Endpoints {
		// One host route per address, however many ports it serves.
		if pinned[e.IP] {
			continue
		}
		pinned[e.IP] = true
		way := p.Physical
		if e.IP.Is6() {
			way = p.Physical6
		}
		if way.Index != 0 {
			routes = append(routes, ownedRoute{quotePowerShell(way.Alias), netip.PrefixFrom(e.IP, e.IP.BitLen()).String(), way.NextHop.String()})
		}
	}
	for _, d := range windowsHalfDefaults {
		routes = append(routes, ownedRoute{tunnel, d, "0.0.0.0"})
	}
	if p.IPv6 {
		for _, d := range windowsHalfDefaults6 {
			routes = append(routes, ownedRoute{tunnel, d, "::"})
		}
	}
	routeStage := ProtectedIPv4Stage{
		Apply: func(context.Context) (func() error, error) {
			var undos []string
			seen := map[string]bool{}
			release := func() error {
				var errs []error
				for i := len(undos) - 1; i >= 0; i-- {
					if _, err := undo(undos[i]); err != nil {
						errs = append(errs, err)
					}
				}
				return errors.Join(errs...)
			}
			for _, r := range routes {
				if seen[r.prefix] {
					continue
				}
				seen[r.prefix] = true
				// An unknown outcome still removes every route this stage
				// confirmed, but reports failure so the guard is retained.
				unconfirmed := func(prefix string) func() error {
					return func() error {
						return errors.Join(release(), fmt.Errorf("native route %s ownership unconfirmed", prefix))
					}
				}
				out, err := setup(windowsRouteCreateScript(r.iface, r.prefix, r.hop))
				if err != nil {
					return unconfirmed(r.prefix), err
				}
				switch strings.TrimSpace(out) {
				case "EXISTING":
					continue
				case "CONFLICT":
					return release, fmt.Errorf("native route %s conflicts with an existing route", r.prefix)
				}
				index, ok := windowsCreatedRouteIndex(strings.TrimSpace(out))
				if !ok {
					return unconfirmed(r.prefix), fmt.Errorf("native route %s ownership unconfirmed", r.prefix)
				}
				undos = append(undos, windowsRouteRemoveScript(r.iface, r.prefix, r.hop, index))
			}
			return release, nil
		},
		Verify: func(context.Context) error {
			for _, r := range routes {
				out, err := setup(windowsRouteVerifyScript(r.iface, r.prefix, r.hop))
				if err != nil {
					return err
				}
				if strings.TrimSpace(out) != "PRESENT" {
					return fmt.Errorf("route %s missing or changed", r.prefix)
				}
			}
			return nil
		},
	}

	dnsStage := ProtectedIPv4Stage{
		Apply: func(context.Context) (func() error, error) {
			if len(p.DNS) == 0 {
				return func() error { return nil }, nil
			}
			// Capture the adapter's prior IPv4 DNS servers and metric before
			// changing either, so disconnect restores exactly that state
			// rather than a reset to defaults.
			out, err := setup(windowsDNSBaselineScript(tunnel))
			if err != nil {
				return func() error { return nil }, err // nothing changed yet
			}
			base, err := parseWindowsDNSBaseline(out)
			if err != nil {
				return func() error { return nil }, err
			}
			restore := func() error {
				out, err := undo(windowsDNSRestoreScript(tunnel, base))
				if err == nil && strings.TrimSpace(out) != "DNS-RESTORED" {
					err = errors.New("tunnel DNS and metric restoration unconfirmed")
				}
				return err
			}
			_, err = setup(fmt.Sprintf("Set-DnsClientServerAddress -InterfaceAlias %s -ServerAddresses %s -ErrorAction Stop; Set-NetIPInterface -InterfaceAlias %s -AddressFamily IPv4 -InterfaceMetric 1 -PolicyStore ActiveStore -ErrorAction Stop",
				tunnel, windowsDNSList(p.DNS), tunnel))
			return restore, err
		},
		Verify: func(context.Context) error {
			if len(p.DNS) == 0 {
				return nil
			}
			out, err := setup(fmt.Sprintf("(@(Get-DnsClientServerAddress -InterfaceAlias %s -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses) -join ','", tunnel))
			if err != nil {
				return err
			}
			want := make([]string, len(p.DNS))
			for i, d := range p.DNS {
				want[i] = d.String()
			}
			if strings.TrimSpace(out) != strings.Join(want, ",") {
				return errors.New("tunnel DNS readback mismatch")
			}
			return nil
		},
	}
	if p.Guard != nil {
		guard = *p.Guard
	}
	return ConfigureProtectedIPv4(ctx, ProtectedIPv4Stages{Guard: guard, Routes: routeStage, DNS: dnsStage})
}

func windowsDNSList(servers []netip.Addr) string {
	q := make([]string, len(servers))
	for i, s := range servers {
		q[i] = quotePowerShell(s.String())
	}
	return strings.Join(q, ",")
}

func windowsRouteVerifyScript(qiface, prefix, hop string) string {
	return fmt.Sprintf(`$alias = %s; $prefix = '%s'; $hop = '%s';
$r = @(Get-NetRoute -PolicyStore ActiveStore -ErrorAction Stop | Where-Object { $_.DestinationPrefix -eq $prefix -and $_.InterfaceAlias -eq $alias -and $_.NextHop -eq $hop });
if ($r.Count -eq 1) { Write-Output 'PRESENT' } else { Write-Output 'ABSENT' }`, qiface, prefix, hop)
}

// windowsDNSBaseline is the tunnel adapter's IPv4 DNS and metric state
// captured before the full tunnel changes it.
type windowsDNSBaseline struct {
	Servers         []netip.Addr
	Metric          uint32
	AutomaticMetric bool
}

func windowsDNSBaselineScript(qiface string) string {
	return fmt.Sprintf(`$alias = %s;
$dns = @((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses);
$ip = @(Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);
if ($ip.Count -ne 1) { throw 'tunnel interface baseline unconfirmed' };
Write-Output ('DNSBASE:' + ($dns -join ',') + '|' + $ip[0].InterfaceMetric + '|' + $ip[0].AutomaticMetric)`, qiface)
}

func parseWindowsDNSBaseline(raw string) (windowsDNSBaseline, error) {
	body, ok := strings.CutPrefix(strings.TrimSpace(raw), "DNSBASE:")
	parts := strings.Split(body, "|")
	if !ok || len(parts) != 3 {
		return windowsDNSBaseline{}, errors.New("tunnel DNS baseline unconfirmed")
	}
	var b windowsDNSBaseline
	if parts[0] != "" {
		for _, s := range strings.Split(parts[0], ",") {
			a, err := netip.ParseAddr(s)
			if err != nil || !a.Is4() {
				return windowsDNSBaseline{}, errors.New("tunnel DNS baseline unconfirmed")
			}
			b.Servers = append(b.Servers, a)
		}
	}
	m, err := strconv.ParseUint(parts[1], 10, 32)
	if err != nil {
		return windowsDNSBaseline{}, errors.New("tunnel metric baseline unconfirmed")
	}
	b.Metric = uint32(m)
	switch parts[2] {
	case "Enabled":
		b.AutomaticMetric = true
	case "Disabled":
	default:
		return windowsDNSBaseline{}, errors.New("tunnel metric baseline unconfirmed")
	}
	return b, nil
}

// windowsDNSRestoreScript puts back the captured servers and metric, then
// reads both back before reporting success.
func windowsDNSRestoreScript(qiface string, b windowsDNSBaseline) string {
	dns := "Set-DnsClientServerAddress -InterfaceAlias $alias -ResetServerAddresses -ErrorAction Stop"
	if len(b.Servers) > 0 {
		dns = "Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses " + windowsDNSList(b.Servers) + " -ErrorAction Stop"
	}
	metric := fmt.Sprintf("Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -InterfaceMetric %d -PolicyStore ActiveStore -ErrorAction Stop", b.Metric)
	check := fmt.Sprintf("$ip[0].InterfaceMetric -ne %d", b.Metric)
	if b.AutomaticMetric {
		metric = "Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -AutomaticMetric Enabled -PolicyStore ActiveStore -ErrorAction Stop"
		check = "$ip[0].AutomaticMetric -ne 'Enabled'"
	}
	want := make([]string, len(b.Servers))
	for i, a := range b.Servers {
		want[i] = a.String()
	}
	return fmt.Sprintf(`$alias = %s; %s; %s;
$got = (@((Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses) -join ',');
$ip = @(Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction Stop);
if ($got -ne '%s' -or $ip.Count -ne 1 -or (%s)) { throw 'tunnel DNS and metric readback unconfirmed' };
Write-Output 'DNS-RESTORED'`, qiface, dns, metric, strings.Join(want, ","), check)
}

// maxTransportEndpoints covers 17 direct endpoints and three carriers on each
// address.
const maxTransportEndpoints = 68
