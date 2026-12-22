// SPDX-License-Identifier: Apache-2.0

package uapiwire

import "testing"

func TestCheckListenerPortSET(t *testing.T) {
	primary := uint16(51820)
	oldExtra := []uint16{51821}
	for _, lines := range [][]string{
		{"chimera_listen_extra_ports=51820", ""},
		{"listen_port=51821", ""},
		{"listen_port=51825", "chimera_listen_extra_ports=51826", ""},
		{"chimera_listen_extra_ports=1", "chimera_listen_extra_ports=2", ""},
		{"listen_port=1", "listen_port=2", ""},
		{"chimera_listen_extra_ports=65536", ""},
	} {
		if err := CheckListenerPortSET(lines, primary, oldExtra); err == nil {
			t.Errorf("accepted unsafe %q", lines)
		}
	}
	for _, lines := range [][]string{
		{"chimera_listen_extra_ports=51822", ""},
		{"listen_port=0", ""},
		{"listen_port=51824", ""},
	} {
		if err := CheckListenerPortSET(lines, primary, oldExtra); err != nil {
			t.Errorf("rejected valid %q: %v", lines, err)
		}
	}
	// Verify the core policy never mutates caller-owned listener state.
	if oldExtra[0] != 51821 || primary != 51820 {
		t.Fatal("mutated caller-owned state")
	}
}
