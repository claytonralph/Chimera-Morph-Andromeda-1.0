// SPDX-License-Identifier: Apache-2.0

package sessionlifecycle

import (
	"testing"

	"chimera.dev/contracts"
)

func TestTerminalRecoveryNeverAdmitted(t *testing.T) {
	s := contracts.Status{Active: true, Carrier: contracts.CarrierStatus{Mode: "direct", Running: true}, ConnectionState: "receive_recovery_failed"}
	for _, pq := range []bool{false, true} {
		if ConfirmOrdinaryStartup(s, pq) == nil {
			t.Fatal("terminal recovery admitted")
		}
	}
	s.ConnectionState = "receive_recovering"
	if ConfirmOrdinaryStartup(s, false) != nil {
		t.Fatal("recoverable state rejected")
	}
}
