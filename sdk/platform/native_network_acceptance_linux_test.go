//go:build linux && chimera_native_acceptance

// SPDX-License-Identifier: Apache-2.0
package platform

import (
	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestNativeLinuxNetworkPlanOwnership(t *testing.T) {
	if os.Getenv("CHIMERA_NATIVE_PLATFORM_ACCEPTANCE") != "1" {
		t.Skip("native platform acceptance is opt-in")
	}
	if os.Geteuid() != 0 {
		t.Fatal("native network acceptance requires the isolated runner's root context")
	}
	iface := os.Getenv("CHIMERA_NATIVE_TUN")
	if iface == "" {
		t.Fatal("native TUN fixture name is required")
	}
	run := func(args ...string) string {
		t.Helper()
		out, err := exec.Command("ip", args...).CombinedOutput()
		if err != nil {
			t.Fatalf("ip %s failed: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
		}
		return strings.TrimSpace(string(out))
	}
	if !strings.Contains(run("link", "show", "dev", iface), iface) {
		t.Fatal("pre-provisioned TUN fixture unavailable")
	}
	baseline, err := net.InterfaceByName(iface)
	if err != nil {
		t.Fatal(err)
	}
	beforeRoutes := run("-4", "route", "show")
	plan := c.NetworkPlan{
		Interface: iface,
		MTU:       1380,
		Addresses: []netip.Prefix{netip.MustParsePrefix("10.240.0.1/24")},
		Routes:    []netip.Prefix{netip.MustParsePrefix("10.240.1.0/24")},
	}
	cleanup, err := (Configurator{}).ConfigureNetwork(plan)
	if err != nil {
		t.Log("isolated route readback:", run("-4", "route", "show", "exact", "10.240.1.0/24"))
		t.Fatal("native network plan rejected", err)
	}
	if addr := run("-o", "-4", "addr", "show", "dev", iface); !strings.Contains(addr, "10.240.0.1/24") {
		t.Fatal("authorised address not installed", addr)
	}
	if route := run("-4", "route", "show", "exact", "10.240.1.0/24"); !strings.Contains(route, "dev "+iface) {
		t.Fatal("authorised route not installed on owned interface", route)
	}
	if link := run("-o", "link", "show", "dev", iface); !strings.Contains(link, ",UP") {
		t.Fatal("owned interface not brought up", link)
	}
	if err := cleanup(); err != nil {
		t.Fatal("native resource cleanup failed", err)
	}
	if err := cleanup(); err != nil {
		t.Fatal("cached cleanup result changed", err)
	}
	if addr := run("-o", "-4", "addr", "show", "dev", iface); strings.Contains(addr, "10.240.0.1/24") {
		t.Fatal("owned address remained after cleanup", addr)
	}
	if route := run("-4", "route", "show", "exact", "10.240.1.0/24"); route != "" {
		t.Fatal("owned route remained after cleanup", route)
	}
	if link := run("-o", "link", "show", "dev", iface); strings.Contains(link, ",UP") {
		t.Fatal("owned interface remained up after cleanup", link)
	}
	restored, err := net.InterfaceByName(iface)
	if err != nil || restored.MTU != baseline.MTU || restored.Flags&net.FlagUp != baseline.Flags&net.FlagUp {
		t.Fatal("original interface MTU or administrative state not restored", err)
	}
	if afterRoutes := run("-4", "route", "show"); afterRoutes != beforeRoutes {
		t.Fatalf("unrelated route inventory changed\nbefore: %s\nafter: %s", beforeRoutes, afterRoutes)
	}
}
