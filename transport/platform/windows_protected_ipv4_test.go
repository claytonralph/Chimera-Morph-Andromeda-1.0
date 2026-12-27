// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

type fakeWindowsHost struct {
	log                 []string
	failInstall         bool
	failAfterCheckpoint bool
	stateOutput         string
	failRoute           string
	statePresent        bool
	routes              map[string]bool
	dns                 string
	metric              string // "auto" or a number
	baseDNS             string
	failBaseline        bool
}

func (h *fakeWindowsHost) run(script string) (string, error) {
	h.log = append(h.log, script)
	switch {
	case strings.Contains(script, "DNSBASE:"):
		if h.failBaseline {
			return "", errors.New("baseline unavailable")
		}
		if h.metric == "" {
			h.metric = "auto"
		}
		if h.metric == "auto" {
			return "DNSBASE:" + h.dns + "|35|Enabled", nil
		}
		return "DNSBASE:" + h.dns + "|" + h.metric + "|Disabled", nil
	case strings.Contains(script, "DNS-RESTORED"):
		if strings.Contains(script, "-ResetServerAddresses") {
			h.dns = ""
		} else {
			h.dns = h.baseDNS
		}
		if strings.Contains(script, "-AutomaticMetric Enabled") {
			h.metric = "auto"
		} else {
			_, rest, _ := strings.Cut(script, "-InterfaceMetric ")
			h.metric, _, _ = strings.Cut(rest, " ")
		}
		return "DNS-RESTORED", nil
	case strings.Contains(script, "firewall-state.json"):
		if h.stateOutput != "" {
			return h.stateOutput, nil
		}
		if h.statePresent {
			return "PRESENT", nil
		}
		return "ABSENT", nil
	case strings.Contains(script, "-Action Install"):
		if h.failAfterCheckpoint {
			h.statePresent = true
			return "", errors.New("installation outcome uncertain")
		}
		if h.failInstall {
			return "", errors.New("third-party outbound allow rules exist")
		}
		h.statePresent = true
		return "", nil
	case strings.Contains(script, "-Action Verify"):
		if !h.statePresent {
			return "", errors.New("lockdown absent")
		}
		return "", nil
	case strings.Contains(script, "-Action Remove"):
		h.statePresent = false
		return "", nil
	case strings.Contains(script, "New-NetRoute"):
		p := scriptPrefix(script)
		if p == h.failRoute {
			return "", errors.New("route failure")
		}
		h.routes[p] = true
		return "CREATED:7", nil
	case strings.Contains(script, "Remove-NetRoute"):
		delete(h.routes, scriptPrefix(script))
		return "", nil
	case strings.Contains(script, "Write-Output 'PRESENT'"):
		if h.routes[scriptPrefix(script)] {
			return "PRESENT", nil
		}
		return "ABSENT", nil
	case strings.Contains(script, "-ResetServerAddresses"):
		h.dns = ""
		return "", nil
	case strings.Contains(script, "-ServerAddresses"):
		h.dns = "10.8.0.1"
		h.metric = "1"
		return "", nil
	case strings.Contains(script, "Get-DnsClientServerAddress"):
		return h.dns, nil
	}
	return "", errors.New("unexpected script: " + script)
}

func scriptPrefix(script string) string {
	_, rest, _ := strings.Cut(script, "$prefix = '")
	p, _, _ := strings.Cut(rest, "'")
	return p
}

func windowsPlanFixture() WindowsProtectedIPv4Plan {
	return WindowsProtectedIPv4Plan{
		TunnelAlias:    "Chimera",
		Physical:       WindowsPhysicalPath{Alias: "Ethernet", NextHop: netip.MustParseAddr("192.168.1.1"), Index: 4},
		Program:        `C:\Program Files\Chimera\chimera.exe`,
		LockdownScript: `C:\Program Files\Chimera\Set-ChimeraLockdown.ps1`,
		Endpoints:      []WindowsTransportEndpoint{{IP: netip.MustParseAddr("203.0.113.7"), Protocol: "udp", Port: 51820}},
		DNS:            []netip.Addr{netip.MustParseAddr("10.8.0.1")},
	}
}

func TestWindowsProtectedIPv4FullLifecycle(t *testing.T) {
	h := &fakeWindowsHost{routes: map[string]bool{}}
	cleanup, err := ConfigureWindowsProtectedIPv4(context.Background(), windowsPlanFixture(), h.run, h.run)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"203.0.113.7/32", "0.0.0.0/1", "128.0.0.0/1"} {
		if !h.routes[p] {
			t.Fatalf("route %s not installed: %v", p, h.routes)
		}
	}
	if !h.statePresent || h.dns != "10.8.0.1" {
		t.Fatal("guard or DNS missing")
	}
	install := firstContaining(h.log, "-Action Install")
	firstRoute := firstContaining(h.log, "New-NetRoute")
	if install < 0 || firstRoute < install {
		t.Fatal("routes changed before the firewall barrier was installed")
	}
	if !strings.Contains(h.log[install], "'203.0.113.7,UDP,51820'") || !strings.Contains(h.log[install], "-PhysicalAlias 'Ethernet'") {
		t.Fatalf("allowlist not passed: %s", h.log[install])
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if len(h.routes) != 0 || h.statePresent || h.dns != "" {
		t.Fatalf("not restored: routes=%v guard=%v dns=%q", h.routes, h.statePresent, h.dns)
	}
	if firstContaining(h.log, "-Action Remove") < lastContaining(h.log, "Remove-NetRoute") {
		t.Fatal("barrier removed before routes were restored")
	}
}

func TestWindowsProtectedIPv4InstallRefusalLeavesHostOpen(t *testing.T) {
	h := &fakeWindowsHost{routes: map[string]bool{}, failInstall: true}
	if _, err := ConfigureWindowsProtectedIPv4(context.Background(), windowsPlanFixture(), h.run, h.run); err == nil {
		t.Fatal("install failure must fail connect")
	} else if strings.Contains(err.Error(), "rollback") {
		t.Fatalf("refused install before checkpoint is not a rollback failure: %v", err)
	}
	if len(h.routes) != 0 || firstContaining(h.log, "New-NetRoute") >= 0 {
		t.Fatal("routes must not be touched without a barrier")
	}
}

func TestWindowsProtectedIPv4RouteFailureKeepsBarrier(t *testing.T) {
	h := &fakeWindowsHost{routes: map[string]bool{}, failRoute: "128.0.0.0/1"}
	if _, err := ConfigureWindowsProtectedIPv4(context.Background(), windowsPlanFixture(), h.run, h.run); err == nil {
		t.Fatal("route failure must fail connect")
	}
	if !h.statePresent {
		t.Fatal("an unconfirmed route outcome must keep the firewall barrier")
	}
	if len(h.routes) != 0 {
		t.Fatalf("confirmed routes must still be removed: %v", h.routes)
	}
}

func TestWindowsProtectedIPv4PlanValidation(t *testing.T) {
	bad := []func(*WindowsProtectedIPv4Plan){
		func(p *WindowsProtectedIPv4Plan) { p.Physical.Alias = "Chimera" },
		func(p *WindowsProtectedIPv4Plan) { p.Endpoints[0].IP = netip.MustParseAddr("2001:db8::1") },
		func(p *WindowsProtectedIPv4Plan) { p.Endpoints = nil },
		func(p *WindowsProtectedIPv4Plan) { p.Program = `relative\chimera.exe` },
		func(p *WindowsProtectedIPv4Plan) { p.TunnelAlias = "x'; Remove-Item C:\\" },
		func(p *WindowsProtectedIPv4Plan) { p.DNS = []netip.Addr{netip.MustParseAddr("2001:db8::53")} },
		func(p *WindowsProtectedIPv4Plan) { p.Physical.Index = 0 },
	}
	for i, mutate := range bad {
		p := windowsPlanFixture()
		p.Endpoints = append([]WindowsTransportEndpoint(nil), p.Endpoints...)
		mutate(&p)
		if ValidateWindowsProtectedIPv4Plan(p) == nil {
			t.Fatalf("case %d accepted", i)
		}
	}
	if err := ValidateWindowsProtectedIPv4Plan(windowsPlanFixture()); err != nil {
		t.Fatal(err)
	}
}

func TestParseWindowsPhysicalPath(t *testing.T) {
	p, err := ParseWindowsPhysicalPath("PATH:Wi-Fi|192.168.0.1|12\r\n")
	if err != nil || p.Alias != "Wi-Fi" || p.Index != 12 || p.NextHop.String() != "192.168.0.1" {
		t.Fatalf("%+v %v", p, err)
	}
	for _, s := range []string{"", "PATH:Wi-Fi|0.0.0.0|12", "PATH:Wi-Fi|fe80::1|12", "PATH:a|1.2.3.4|0"} {
		if _, err := ParseWindowsPhysicalPath(s); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}

func TestClearStaleWindowsLockdown(t *testing.T) {
	h := &fakeWindowsHost{routes: map[string]bool{}, statePresent: true}
	removed, err := ClearStaleWindowsLockdown(windowsPlanFixture().LockdownScript, h.run)
	if err == nil || removed || !h.statePresent || firstContaining(h.log, "-Action Remove") >= 0 {
		t.Fatalf("existing guard must remain: removed=%v err=%v", removed, err)
	}
	h.statePresent = false
	removed, err = ClearStaleWindowsLockdown(windowsPlanFixture().LockdownScript, h.run)
	if err != nil || removed {
		t.Fatal("absent state must be a no-op")
	}
}

func TestWindowsProtectedIPv4RefusesExistingOrUnknownCheckpoint(t *testing.T) {
	for _, h := range []*fakeWindowsHost{
		{statePresent: true}, {stateOutput: "UNKNOWN"},
	} {
		if _, err := ConfigureWindowsProtectedIPv4(context.Background(), windowsPlanFixture(), h.run, h.run); err == nil {
			t.Fatal("accepted unresolved ownership")
		}
		for _, forbidden := range []string{"-Action Install", "-Action Remove", "New-NetRoute", "-ServerAddresses"} {
			if firstContaining(h.log, forbidden) >= 0 {
				t.Fatalf("changed host state: %s", forbidden)
			}
		}
	}
}

func TestWindowsProtectedIPv4FailedInstallRetainsUncertainCheckpoint(t *testing.T) {
	h := &fakeWindowsHost{failAfterCheckpoint: true}
	_, err := ConfigureWindowsProtectedIPv4(context.Background(), windowsPlanFixture(), h.run, h.run)
	var rollback *RollbackError
	if !errors.As(err, &rollback) || !h.statePresent || firstContaining(h.log, "-Action Remove") >= 0 || firstContaining(h.log, "New-NetRoute") >= 0 {
		t.Fatalf("uncertain guard must remain: %v, %v", err, h.log)
	}
}

func firstContaining(log []string, s string) int {
	for i, l := range log {
		if strings.Contains(l, s) {
			return i
		}
	}
	return -1
}

func lastContaining(log []string, s string) int {
	for i := len(log) - 1; i >= 0; i-- {
		if strings.Contains(log[i], s) {
			return i
		}
	}
	return -1
}

func TestWindowsProtectedDNSRestoresCapturedBaseline(t *testing.T) {
	for _, tc := range []struct{ dns, metric string }{{"", "auto"}, {"192.0.2.53", "25"}} {
		h := &fakeWindowsHost{routes: map[string]bool{}, dns: tc.dns, baseDNS: tc.dns, metric: tc.metric}
		cleanup, err := ConfigureWindowsProtectedIPv4(context.Background(), windowsPlanFixture(), h.run, h.run)
		if err != nil {
			t.Fatal(err)
		}
		if h.dns != "10.8.0.1" || h.metric != "1" {
			t.Fatalf("VPN DNS not applied: dns=%q metric=%q", h.dns, h.metric)
		}
		if err := cleanup(); err != nil {
			t.Fatal(err)
		}
		if h.dns != tc.dns || h.metric != tc.metric {
			t.Fatalf("baseline not restored: got dns=%q metric=%q, want %q %q", h.dns, h.metric, tc.dns, tc.metric)
		}
	}
}

func TestWindowsProtectedDNSBaselineFailureChangesNothing(t *testing.T) {
	h := &fakeWindowsHost{routes: map[string]bool{}, failBaseline: true}
	if _, err := ConfigureWindowsProtectedIPv4(context.Background(), windowsPlanFixture(), h.run, h.run); err == nil {
		t.Fatal("unreadable DNS baseline must fail connect")
	}
	if firstContaining(h.log, "-ServerAddresses '") >= 0 {
		t.Fatal("DNS must not be changed without a captured baseline")
	}
	if h.statePresent || len(h.routes) != 0 {
		t.Fatal("earlier stages must be rolled back after a clean DNS refusal")
	}
}

func TestParseWindowsDNSBaseline(t *testing.T) {
	b, err := parseWindowsDNSBaseline("DNSBASE:192.0.2.1,192.0.2.2|15|Disabled\r\n")
	if err != nil || len(b.Servers) != 2 || b.Metric != 15 || b.AutomaticMetric {
		t.Fatalf("%+v %v", b, err)
	}
	for _, bad := range []string{"", "DNSBASE:|x|Enabled", "DNSBASE:fd00::1|5|Enabled", "DNSBASE:|5|Maybe", "DNSBASE:|5"} {
		if _, err := parseWindowsDNSBaseline(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}

func TestWindowsProtectedIPv4CallerGuardReplacesLockdownScript(t *testing.T) {
	h := &fakeWindowsHost{routes: map[string]bool{}}
	var order []string
	plan := windowsPlanFixture()
	plan.LockdownScript = ""
	plan.Guard = &ProtectedIPv4Stage{
		Apply: func(context.Context) (func() error, error) {
			order = append(order, "guard-on:"+itoaRoutes(h))
			return func() error { order = append(order, "guard-off:"+itoaRoutes(h)); return nil }, nil
		},
		Verify: func(context.Context) error { return nil },
	}
	cleanup, err := ConfigureWindowsProtectedIPv4(context.Background(), plan, h.run, h.run)
	if err != nil {
		t.Fatal(err)
	}
	if firstContaining(h.log, "Set-ChimeraLockdown") >= 0 || firstContaining(h.log, "-Action") >= 0 {
		t.Fatalf("lockdown script used although a caller guard was supplied: %v", h.log)
	}
	if !h.routes["0.0.0.0/1"] || h.dns != "10.8.0.1" {
		t.Fatal("routes or DNS missing under the caller guard")
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if len(order) != 2 || order[0] != "guard-on:0" || order[1] != "guard-off:0" {
		t.Fatalf("guard must wrap every route change: %v", order)
	}
	bad := windowsPlanFixture()
	bad.LockdownScript = ""
	if _, err := ConfigureWindowsProtectedIPv4(context.Background(), bad, h.run, h.run); err == nil {
		t.Fatal("plan without any kill switch admitted")
	}
	bad.Guard = &ProtectedIPv4Stage{Apply: plan.Guard.Apply}
	if _, err := ConfigureWindowsProtectedIPv4(context.Background(), bad, h.run, h.run); err == nil {
		t.Fatal("guard without verification admitted")
	}
}

func itoaRoutes(h *fakeWindowsHost) string {
	n := 0
	for _, on := range h.routes {
		if on {
			n++
		}
	}
	return strconv.Itoa(n)
}

// An Autopilot profile lists one server several times (direct UDP, QUIC and
// TLS ports). It gets one host route, created once and read back once per
// verification pass (after applying, then the final confirmation), while
// every port still reaches the barrier's allowlist.
func TestWindowsProtectedIPv4OneRoutePerAddress(t *testing.T) {
	h := &fakeWindowsHost{routes: map[string]bool{}}
	p := windowsPlanFixture()
	ip := p.Endpoints[0].IP
	p.Endpoints = append(p.Endpoints,
		WindowsTransportEndpoint{IP: ip, Protocol: "udp", Port: 443},
		WindowsTransportEndpoint{IP: ip, Protocol: "tcp", Port: 443})
	cleanup, err := ConfigureWindowsProtectedIPv4(context.Background(), p, h.run, h.run)
	if err != nil {
		t.Fatal(err)
	}
	creates, checks := 0, 0
	for _, l := range h.log {
		if strings.Contains(l, "$prefix = '203.0.113.7/32'") {
			if strings.Contains(l, "New-NetRoute") {
				creates++
			} else if !strings.Contains(l, "Remove-NetRoute") {
				checks++
			}
		}
	}
	if creates != 1 || checks != 2 {
		t.Fatalf("host route created %d and checked %d times, want 1 and 2", creates, checks)
	}
	install := h.log[firstContaining(h.log, "-Action Install")]
	for _, want := range []string{"'203.0.113.7,UDP,51820'", "'203.0.113.7,UDP,443'", "'203.0.113.7,TCP,443'"} {
		if !strings.Contains(install, want) {
			t.Fatalf("allowlist lost %s: %s", want, install)
		}
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	if len(h.routes) != 0 {
		t.Fatalf("routes left behind: %v", h.routes)
	}
}

func TestWindowsFullTunnelWithIPv6(t *testing.T) {
	six := WindowsPhysicalPath{Alias: "Ethernet", NextHop: netip.MustParseAddr("fe80::1"), Index: 4}
	guard := ProtectedIPv4Stage{Apply: func(context.Context) (func() error, error) { return func() error { return nil }, nil }, Verify: func(context.Context) error { return nil }}
	base := windowsPlanFixture()
	base.Guard = &guard
	base.IPv6 = true
	base.Endpoints = append(base.Endpoints, WindowsTransportEndpoint{IP: netip.MustParseAddr("2001:db8::7"), Protocol: "udp", Port: 51820})
	half := []string{"0.0.0.0/1", "128.0.0.0/1", "::/1", "8000::/1"}
	for name, c := range map[string]struct {
		four, six WindowsPhysicalPath
		pins      []string
	}{
		"both":      {base.Physical, six, []string{"203.0.113.7/32", "2001:db8::7/128"}},
		"IPv4 only": {base.Physical, WindowsPhysicalPath{}, []string{"203.0.113.7/32"}},
		"IPv6 only": {WindowsPhysicalPath{}, six, []string{"2001:db8::7/128"}},
	} {
		p := base
		p.Physical, p.Physical6 = c.four, c.six
		h := &fakeWindowsHost{routes: map[string]bool{}}
		cleanup, err := ConfigureWindowsProtectedIPv4(context.Background(), p, h.run, h.run)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		want := append(append([]string{}, half...), c.pins...)
		if len(h.routes) != len(want) {
			t.Errorf("%s: routes %v, want %v", name, h.routes, want)
		}
		for _, w := range want {
			if !h.routes[w] {
				t.Errorf("%s: no route %s", name, w)
			}
		}
		if err := cleanup(); err != nil || len(h.routes) != 0 {
			t.Errorf("%s: cleanup %v left %v", name, err, h.routes)
		}
	}
	p := base
	p.Physical = WindowsPhysicalPath{}
	if ValidateWindowsProtectedIPv4Plan(p) == nil {
		t.Error("accepted a plan without any network")
	}
	p = base
	p.Guard = nil
	if ValidateWindowsProtectedIPv4Plan(p) == nil {
		t.Error("the firewall script does not know IPv6")
	}
}

func TestParseWindowsPhysicalPath6(t *testing.T) {
	for _, s := range []string{"PATH:Wi-Fi|fe80::1|12", "PATH:Wi-Fi|fe80::1%12|12\r\n"} {
		if p, err := ParseWindowsPhysicalPath6(s); err != nil || p.NextHop.String() != "fe80::1" || p.Index != 12 {
			t.Fatalf("%q: %+v %v", s, p, err)
		}
	}
	for _, s := range []string{"", "PATH:Wi-Fi|::|12", "PATH:Wi-Fi|192.168.0.1|12", "PATH:a|fe80::1|0"} {
		if _, err := ParseWindowsPhysicalPath6(s); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}
