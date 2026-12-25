// SPDX-License-Identifier: Apache-2.0

package platform

import (
	"net/netip"
	"strings"
	"testing"

	c "github.com/claytonralph/Chimera-Morph-Andromeda-1.0/sdk/contracts"
)

func winPlan() c.NetworkPlan {
	return c.NetworkPlan{Interface: "Chimera ' lab", MTU: 1420, Addresses: []netip.Prefix{netip.MustParsePrefix("10.1.0.1/24")}, Routes: []netip.Prefix{netip.MustParsePrefix("10.2.0.3/24"), netip.MustParsePrefix("10.2.0.4/24"), netip.MustParsePrefix("2001:db8::/64")}}
}

func TestWindowsRouteReceiptRequiresExactIdentity(t *testing.T) {
	for _, fixture := range []struct {
		raw   string
		index uint32
		ok    bool
	}{
		{"CREATED:1", 1, true}, {"CREATED:4294967295", 4294967295, true},
		{"CREATED:0", 0, false}, {"CREATED:+42", 0, false}, {"CREATED: 42", 0, false}, {"CREATED:42\n", 0, false}, {"EXISTING", 0, false},
	} {
		index, ok := windowsCreatedRouteIndex(fixture.raw)
		if ok != fixture.ok || ok && index != fixture.index {
			t.Fatalf("%q: %d %v", fixture.raw, index, ok)
		}
	}
	create := windowsRouteCreateScript("'Chimera'", "10.20.0.0/16", "0.0.0.0")
	for _, want := range []string{"$existing.Count -eq 1", "$existing[0].NextHop -eq $hop", "$readback.Count -ne 1", "$readback[0].RouteMetric -ne 5", "CREATED:"} {
		if !strings.Contains(create, want) {
			t.Fatalf("missing creation predicate %q", want)
		}
	}
	remove := windowsRouteRemoveScript("'Chimera'", "10.20.0.0/16", "0.0.0.0", 42)
	for _, want := range []string{"$index = 42", "$_.InterfaceIndex -eq $index", "$owned.Count -ne 1", "$owned[0].NextHop -ne $hop", "$owned[0].RouteMetric -ne 5", "$remaining.Count -ne 0"} {
		if !strings.Contains(remove, want) {
			t.Fatalf("missing removal predicate %q", want)
		}
	}
}

func TestWindowsAddressOwnershipPredicates(t *testing.T) {
	create := windowsAddressCreateScript("'Chimera'", "10.20.0.2", 24)
	for _, want := range []string{"$existing.Count -gt 0", "$readback.Count -ne 1", "$readback[0].PrefixLength -ne $bits", "$readback[0].InterfaceIndex -le 0"} {
		if !strings.Contains(create, want) {
			t.Fatalf("missing creation predicate %q", want)
		}
	}
	remove := windowsAddressRemoveScript("'Chimera'", "10.20.0.2", 24, 42)
	for _, want := range []string{"$index = 42", "$_.InterfaceIndex -eq $index", "$owned.Count -ne 1", "$owned[0].PrefixLength -ne $bits", "$remaining.Count -ne 0"} {
		if !strings.Contains(remove, want) {
			t.Fatalf("missing removal predicate %q", want)
		}
	}
}

func TestWindowsMTUReceiptRejectsAmbiguousValues(t *testing.T) {
	for _, raw := range []string{"", "MTU:0:1500", "MTU:42:0", "MTU:42:-1", "MTU:42:01500", "MTU:42:1500\n", "MTU:042:1500", "MTU:42:1500:1"} {
		if _, _, ok := windowsMTUReceipt(raw); ok {
			t.Fatal(raw)
		}
	}
	if idx, mtu, ok := windowsMTUReceipt("MTU:42:1500"); !ok || idx != 42 || mtu != 1500 {
		t.Fatal(idx, mtu, ok)
	}
}
