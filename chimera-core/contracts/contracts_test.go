// SPDX-License-Identifier: Apache-2.0

package contracts

import "testing"

func TestResourceContractValuesRemainStable(t *testing.T) {
	if ProbePrimaryUDP != 1 || ProbeAuxiliaryUDP != 2 || ProbeFirewallMark != 3 {
		t.Fatal("resource probe contract values changed")
	}
}
