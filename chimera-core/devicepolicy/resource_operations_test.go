// SPDX-License-Identifier: Apache-2.0

package devicepolicy

import (
	"reflect"
	"testing"
)

func TestTypedResourceAdmission(t *testing.T) {
	cases := []struct {
		ops  []ResourceOperation
		want bool
	}{
		{[]ResourceOperation{{Kind: ChangePrimaryPort, Port: 1001}}, false},
		{[]ResourceOperation{{Kind: ChangePrimaryPort, Port: 2000}}, true},
		{[]ResourceOperation{{Kind: ChangeAuxiliaryPorts, Ports: []uint16{1000}}}, false},
		{[]ResourceOperation{{Kind: ChangeAuxiliaryPorts, Ports: []uint16{2000, 2000}}}, false},
		{[]ResourceOperation{{Kind: ChangeAuxiliaryPorts, Ports: []uint16{0}}}, false},
		{[]ResourceOperation{{Kind: ChangePrimaryPort}, {Kind: ChangeAuxiliaryPorts}}, false},
		{[]ResourceOperation{{Kind: 255}}, false},
	}
	for i, c := range cases {
		if err := CheckListenerChanges(c.ops, 1000, []uint16{1001}); (err == nil) != c.want {
			t.Errorf("case %d: %v", i, err)
		}
	}
}

func TestTypedProbePlanPreservesInput(t *testing.T) {
	ports := []uint16{2002, 2001}
	ops := []ResourceOperation{{Kind: ChangeAuxiliaryPorts, Ports: ports}, {Kind: ChangeSocketMark, Mark: 12}}
	got, err := PlanResourceProbes(ops, 1000, 10, []uint16{2001}, true)
	want := []ResourceProbe{{Kind: ProbeAuxiliaryUDP, Port: 2002, Mark: 10}, {Kind: ProbeFirewallMark, Mark: 12}}
	if err != nil || !reflect.DeepEqual(got, want) || !reflect.DeepEqual(ports, []uint16{2002, 2001}) {
		t.Fatalf("plan=%v err=%v input=%v", got, err, ports)
	}
	got, err = PlanResourceProbes(append(ops, ResourceOperation{Kind: 255}), 1000, 10, nil, true)
	if got != nil || err == nil {
		t.Fatal("partial plan on invalid operation")
	}
}
