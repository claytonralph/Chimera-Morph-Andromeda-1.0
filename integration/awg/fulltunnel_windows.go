// SPDX-License-Identifier: Apache-2.0

//go:build windows

package awgadapter

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"chimera.dev/platform"
	"chimera.dev/platform/wfpguard"
	"chimera.dev/winstartup"
	"golang.org/x/sys/windows"
)

const windowsLockdownScriptName = "Set-ChimeraLockdown.ps1"

func init() {
	windowsFullTunnelOwnerAvailable = func() bool { return windowsLockdownInstalled() || wfpguard.Available() }
}

// The lockdown script must sit beside the executable in the protected
// installation directory. Never accept a path from the environment.
func windowsLockdownScript() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	script := filepath.Join(filepath.Dir(exe), windowsLockdownScriptName)
	if st, err := os.Stat(script); err != nil || st.IsDir() {
		return "", errors.New("Windows lockdown owner is not installed beside chimera.exe")
	}
	return script, nil
}

func windowsLockdownInstalled() bool {
	_, err := windowsLockdownScript()
	return err == nil
}

// windowsPowerShellRunner runs one bounded native command with the built-in
// PowerShell from the trusted system directory, never PATH.
func windowsPowerShellRunner(parent context.Context, timeout time.Duration) (platform.WindowsRunner, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil || !filepath.IsAbs(dir) {
		return nil, fmt.Errorf("resolve native PowerShell: %v", err)
	}
	ps := filepath.Join(dir, "WindowsPowerShell", "v1.0", "powershell.exe")
	return func(script string) (string, error) {
		ctx, cancel := context.WithTimeout(parent, timeout)
		defer cancel()
		out, err := exec.CommandContext(ctx, ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
			"-Command", "$ErrorActionPreference='Stop'; "+script).CombinedOutput()
		if err != nil {
			return string(out), fmt.Errorf("PowerShell: %w: %s", err, strings.TrimSpace(redactBackendLog(string(out))))
		}
		return strings.TrimSpace(string(out)), nil
	}, nil
}

// startFullTunnel is the Windows protected full-tunnel owner: a kill switch
// (IPv6 blocked), pinned endpoint routes plus the IPv4 half-defaults, and VPN
// DNS, all ordered by platform.ConfigureProtectedIPv4.
//
// Kill switch owner: the installed Windows Firewall lockdown script when it
// sits beside chimera.exe (installer layout; its block survives a crash of
// chimera.exe), otherwise Chimera's own WFP filters, which also stay in place
// if chimera.exe crashes or is killed (see package wfpguard).
func (m *Manager) startFullTunnel(iface string, cfg Config) (func() error, error) {
	program, err := os.Executable()
	if err != nil {
		return nil, err
	}
	script, scriptErr := windowsLockdownScript()
	useWFP := scriptErr != nil
	if useWFP && !wfpguard.Available() {
		return nil, errors.New("Windows kill switch unavailable: Windows Filtering Platform cannot be opened and Set-ChimeraLockdown.ps1 is not installed")
	}
	if useWFP && m.tunLUID == 0 {
		return nil, errors.New("Windows kill switch: native tunnel adapter identity unavailable")
	}
	if !useWFP {
		cfg = withoutIPv6(cfg) // the lockdown script knows IPv4 only
	}
	// Resolve hostnames while host DNS is still reachable.
	endpoints, dns, err := windowsFullTunnelEndpoints(cfg, resolveTransportIP)
	if err != nil {
		if left, _ := wfpguard.Present(); left {
			err = fmt.Errorf("%w (the internet is still blocked by an earlier session; use Restore internet, then connect again)", err)
		}
		return nil, err
	}
	if !useWFP || !hostHasIPv6(iface) {
		endpoints = slices.DeleteFunc(endpoints, func(e platform.WindowsTransportEndpoint) bool { return e.IP.Is6() })
		if len(endpoints) == 0 {
			return nil, errors.New("the server's address needs IPv6, which is not available here")
		}
	}
	setup, err := windowsPowerShellRunner(context.Background(), 45*time.Second)
	if err != nil {
		return nil, err
	}
	undo, err := windowsPowerShellRunner(context.Background(), 45*time.Second)
	if err != nil {
		return nil, err
	}
	if !useWFP {
		if _, err := platform.ClearStaleWindowsLockdown(script, undo); err != nil {
			return nil, fmt.Errorf("Windows lockdown ownership recovery required: %w", err)
		}
	}
	// Read the physical paths before the half-defaults exist, so they cannot
	// resolve through the tunnel itself. A network can have IPv4, IPv6 or both.
	physical, err4 := windowsPhysicalPath(endpoints, false, setup)
	physical6, err6 := windowsPhysicalPath(endpoints, true, setup)
	if physical.Index == 0 && physical6.Index == 0 {
		return nil, fmt.Errorf("physical route to transport endpoint: %w", errors.Join(err4, err6))
	}
	if errors.Is(err4, errSeveralPaths) || errors.Is(err6, errSeveralPaths) {
		return nil, errors.Join(err4, err6)
	}
	// The default routers at this moment: the server is usually behind them.
	router, router6 := physical, physical6
	if r, ok := defaultRoute4(); ok {
		router.NextHop, router.Index = r.gateway, r.ifIndex
	}
	if r, ok := defaultRoute6(); ok {
		router6.NextHop, router6.Index = r.gateway, r.ifIndex
	}
	plan := platform.WindowsProtectedIPv4Plan{TunnelAlias: iface, Physical: physical, Physical6: physical6, IPv6: carriesIPv6(cfg), Program: program, Endpoints: endpoints, DNS: dns}
	owner := "Windows Firewall lockdown"
	verify := func() error { return winstartup.VerifyLocalLockdownInterface(iface) }
	if useWFP {
		owner = "WFP filters"
		stage, verifyWFP := wfpKillSwitchStage(m.tunLUID, program, endpoints)
		plan.Guard, verify = &stage, verifyWFP
	} else {
		plan.LockdownScript = script
	}
	cleanup, err := platform.ConfigureWindowsProtectedIPv4(context.Background(), plan, setup, undo)
	if err != nil {
		return nil, err
	}
	// Keep re-verifying the kill switch (the Linux owner follows its uplink in
	// the same way) and report a lost kill switch instead of claiming
	// protection.
	m.fullTunnelGuardLost.Store(false)
	ctx, cancel := context.WithCancel(context.Background())
	failures := winstartup.Monitor(ctx, 15*time.Second, verify)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-ctx.Done():
		case err := <-failures:
			if ctx.Err() == nil {
				m.fullTunnelGuardLost.Store(true)
				m.log("ERROR", "Windows kill switch verification failed; traffic is still routed through the VPN but leak protection is NOT confirmed: %v", err)
			}
		}
	}()
	owned := cleanup
	followed := make(chan struct{})
	serverRoutes, serverRoutes6 := platform.NewWindowsServerRoutes(plan, router), platform.NewWindowsServerRoutes6(plan, router6)
	go func() {
		defer close(followed)
		m.followWindowsNetwork(ctx, undo, &followedRoutes{WindowsServerRoutes: serverRoutes, look: defaultRoute4}, &followedRoutes{WindowsServerRoutes: serverRoutes6, look: defaultRoute6})
	}()
	cleanup = func() error {
		cancel()
		<-done
		<-followed
		return errors.Join(serverRoutes.Restore(undo), serverRoutes6.Restore(undo), owned())
	}
	dnsNote := "unchanged (profile has no DNS)"
	if len(dns) > 0 {
		dnsNote = fmt.Sprint(dns)
	}
	m.log("INFO", "Full tunnel active on %s: Windows kill switch on (%s), IPv4 default via VPN, %s, %d transport exception(s) via %s, DNS %s",
		iface, owner, ipv6Note(cfg), len(endpoints), cmp.Or(physical.Alias, physical6.Alias), dnsNote)
	return cleanup, nil
}

var errSeveralPaths = errors.New("Windows full tunnel requires all transport endpoints on one physical path")

// windowsPhysicalPath reads the way to the server's addresses of one family,
// or a zero path and the reason when this network has none. One lookup per
// distinct address: the same server usually appears several times (direct UDP,
// QUIC and TLS ports), and each lookup starts PowerShell.
func windowsPhysicalPath(endpoints []platform.WindowsTransportEndpoint, ipv6 bool, run platform.WindowsRunner) (platform.WindowsPhysicalPath, error) {
	parse := platform.ParseWindowsPhysicalPath
	if ipv6 {
		parse = platform.ParseWindowsPhysicalPath6
	}
	var found platform.WindowsPhysicalPath
	looked := map[netip.Addr]bool{}
	for _, e := range endpoints {
		if e.IP.Is6() != ipv6 || looked[e.IP] {
			continue
		}
		looked[e.IP] = true
		out, err := run(platform.WindowsPhysicalPathScript(e.IP))
		if err != nil {
			return platform.WindowsPhysicalPath{}, err
		}
		path, err := parse(out)
		if err != nil {
			return platform.WindowsPhysicalPath{}, err
		}
		if found.Index != 0 && path != found {
			return found, errSeveralPaths
		}
		found = path
	}
	return found, nil
}

func defaultRoute4() (defaultRoute, bool) {
	return parseDefaultRoute(ipHelperTable(procGetIpForwardTable))
}

// followedRoutes are the routes to the server's addresses of one family, and
// where to look for the default router they should follow.
type followedRoutes struct {
	*platform.WindowsServerRoutes
	look          func() (defaultRoute, bool)
	seen, refused platform.WindowsPhysicalPath
}

// followWindowsNetwork moves the routes to the server when the device's
// default route does: another Wi-Fi, or Wi-Fi to cable. Without it the server
// would stay unreachable until the VPN is turned off and on.
func (m *Manager) followWindowsNetwork(ctx context.Context, run platform.WindowsRunner, families ...*followedRoutes) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		for _, f := range families {
			m.followRoutes(f, run)
		}
	}
}

func (m *Manager) followRoutes(f *followedRoutes, run platform.WindowsRunner) {
	r, ok := f.look()
	if !ok {
		return // no network of this kind at the moment
	}
	next := platform.WindowsPhysicalPath{Alias: f.Current().Alias, NextHop: r.gateway, Index: r.ifIndex}
	if next.Index != f.Current().Index {
		ifi, err := net.InterfaceByIndex(int(r.ifIndex))
		if err != nil {
			return
		}
		next.Alias = ifi.Name
	}
	next = f.Target(next)
	if next == f.Current() {
		f.seen = next
		return
	}
	if next != f.seen {
		f.seen = next // act once it has been the same twice
		return
	}
	if err := f.Move(next, run); err != nil {
		if f.refused != next {
			f.refused = next
			m.log("WARN", "Mobility: network changed but the route to the server could not follow yet: %v", err)
		}
		return
	}
	f.refused = platform.WindowsPhysicalPath{}
	m.log("INFO", "Mobility: network changed; the server is now reached via %s", next.Alias)
}

// wfpKillSwitchStage is the guard stage for Chimera's WFP filter session:
// everything is blocked except the tunnel adapter, loopback, DHCP and
// chimera.exe's own transport endpoints. verify fails until Apply succeeded.
func wfpKillSwitchStage(luid uint64, program string, endpoints []platform.WindowsTransportEndpoint) (platform.ProtectedIPv4Stage, func() error) {
	var guard *wfpguard.Guard
	verify := func() error {
		if guard == nil {
			return errors.New("WFP kill switch not installed")
		}
		return guard.Verify()
	}
	return platform.ProtectedIPv4Stage{
		Apply: func(context.Context) (func() error, error) {
			g, err := wfpguard.Enable(wfpguard.Config{TunnelLUID: luid, Program: program, Endpoints: wfpEndpoints(endpoints)})
			if err != nil {
				return nil, fmt.Errorf("WFP kill switch: %w", err)
			}
			guard = g
			return g.Close, nil
		},
		Verify: func(context.Context) error { return verify() },
	}, verify
}

func wfpEndpoints(in []platform.WindowsTransportEndpoint) []wfpguard.Endpoint {
	out := make([]wfpguard.Endpoint, len(in))
	for i, e := range in {
		out[i] = wfpguard.Endpoint{IP: e.IP, Port: e.Port, Protocol: strings.ToLower(e.Protocol)}
	}
	return out
}
