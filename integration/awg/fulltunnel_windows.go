// SPDX-License-Identifier: Apache-2.0

//go:build windows

package awgadapter

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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
	// Resolve hostnames while host DNS is still reachable.
	endpoints, dns, err := windowsFullTunnelEndpoints(cfg, resolveTransportIP)
	if err != nil {
		if left, _ := wfpguard.Present(); left {
			err = fmt.Errorf("%w (the internet is still blocked by an earlier session; use Restore internet, then connect again)", err)
		}
		return nil, err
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
	// Read the physical path before the half-defaults exist, so it cannot
	// resolve through the tunnel itself.
	out, err := setup(platform.WindowsPhysicalPathScript(endpoints[0].IP))
	if err != nil {
		return nil, fmt.Errorf("physical route to transport endpoint: %w", err)
	}
	physical, err := platform.ParseWindowsPhysicalPath(out)
	if err != nil {
		return nil, err
	}
	// The default router at this moment: the server is usually behind it.
	router := physical
	if r, ok := parseDefaultRoute(ipHelperTable(procGetIpForwardTable)); ok {
		router.NextHop, router.Index = r.gateway, r.ifIndex
	}
	// One lookup per distinct address: the same server usually appears
	// several times (direct UDP, QUIC and TLS ports), and each lookup starts
	// PowerShell.
	looked := map[netip.Addr]bool{endpoints[0].IP: true}
	for _, e := range endpoints[1:] {
		if looked[e.IP] {
			continue
		}
		looked[e.IP] = true
		out, err := setup(platform.WindowsPhysicalPathScript(e.IP))
		if err != nil {
			return nil, err
		}
		other, err := platform.ParseWindowsPhysicalPath(out)
		if err != nil {
			return nil, err
		}
		if other != physical {
			return nil, errors.New("Windows full tunnel requires all transport endpoints on one physical path")
		}
	}
	plan := platform.WindowsProtectedIPv4Plan{TunnelAlias: iface, Physical: physical, Program: program, Endpoints: endpoints, DNS: dns}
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
	serverRoutes := platform.NewWindowsServerRoutes(plan, router)
	go func() {
		defer close(followed)
		m.followWindowsNetwork(ctx, serverRoutes, undo)
	}()
	cleanup = func() error {
		cancel()
		<-done
		<-followed
		return errors.Join(serverRoutes.Restore(undo), owned())
	}
	dnsNote := "unchanged (profile has no DNS)"
	if len(dns) > 0 {
		dnsNote = fmt.Sprint(dns)
	}
	m.log("INFO", "Full tunnel active on %s: Windows kill switch on (%s), IPv4 default via VPN, IPv6 blocked, %d transport exception(s) via %s, DNS %s",
		iface, owner, len(endpoints), physical.Alias, dnsNote)
	return cleanup, nil
}

// followWindowsNetwork moves the routes to the server when the device's
// default route does: another Wi-Fi, or Wi-Fi to cable. Without it the server
// would stay unreachable until the VPN is turned off and on.
func (m *Manager) followWindowsNetwork(ctx context.Context, routes *platform.WindowsServerRoutes, run platform.WindowsRunner) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	var seen, refused platform.WindowsPhysicalPath
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		r, ok := parseDefaultRoute(ipHelperTable(procGetIpForwardTable))
		if !ok {
			continue // no network at the moment
		}
		next := platform.WindowsPhysicalPath{Alias: routes.Current().Alias, NextHop: r.gateway, Index: r.ifIndex}
		if next.Index != routes.Current().Index {
			ifi, err := net.InterfaceByIndex(int(r.ifIndex))
			if err != nil {
				continue
			}
			next.Alias = ifi.Name
		}
		next = routes.Target(next)
		if next == routes.Current() {
			seen = next
			continue
		}
		if next != seen {
			seen = next // act once it has been the same twice
			continue
		}
		if err := routes.Move(next, run); err != nil {
			if refused != next {
				refused = next
				m.log("WARN", "Mobility: network changed but the route to the server could not follow yet: %v", err)
			}
			continue
		}
		refused = platform.WindowsPhysicalPath{}
		m.log("INFO", "Mobility: network changed; the server is now reached via %s", next.Alias)
	}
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
