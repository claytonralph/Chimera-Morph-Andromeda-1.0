// SPDX-License-Identifier: Apache-2.0

package uapiwire

import (
	"testing"

	. "chimera.dev/devicepolicy"
)

func TestPlanResourcePreflight(t *testing.T) {
	lines := []string{
		"jc=3", "listen_port=1200", "chimera_listen_extra_ports=1301,1300",
		"fwmark=20", "listen_port=0", "fwmark=0",
	}
	plan, err := PlanResourcePreflight(lines, 1100, 10, []uint16{1300}, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan) != 3 {
		t.Fatalf("got %#v", plan)
	}
	if plan[0] != (ResourceProbe{Kind: ProbePrimaryUDP, Port: 1200, Mark: 10}) ||
		plan[1] != (ResourceProbe{Kind: ProbeAuxiliaryUDP, Port: 1301, Mark: 10}) ||
		plan[2] != (ResourceProbe{Kind: ProbeFirewallMark, Port: 0, Mark: 20}) {
		t.Fatalf("wrong ordered plan %#v", plan)
	}
	custom, err := PlanResourcePreflight(lines, 1100, 10, []uint16{1300}, false)
	if err != nil || len(custom) != 2 {
		t.Fatalf("unexpected custom bind plan %#v: %v", custom, err)
	}
	unchanged, err := PlanResourcePreflight([]string{"listen_port=1100", "chimera_listen_extra_ports=1300", "fwmark=10"}, 1100, 10, []uint16{1300}, true)
	if err != nil || len(unchanged) != 0 {
		t.Fatalf("unexpected unchanged plan %#v: %v", unchanged, err)
	}
}

func TestPlanResourcePreflightRejectsInvalidLaterDirective(t *testing.T) {
	for _, bad := range []string{"listen_port=65536", "chimera_listen_extra_ports=1000,1000", "fwmark=-1", "fwmark=4294967296", "chimera_listen_extra_ports=0"} {
		plan, err := PlanResourcePreflight([]string{"listen_port=1234", bad}, 0, 0, nil, true)
		if err == nil || plan != nil {
			t.Errorf("%q: plan=%#v err=%v", bad, plan, err)
		}
	}
}
