// SPDX-License-Identifier: Apache-2.0

package awgadapter

import "testing"

func TestBackendCleanupEvidence(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status Status
		want   bool
	}{
		{"inactive", Status{ConnectionState: "disconnected"}, false},
		{"active", Status{Active: true}, true},
		{"connected", Status{Connected: true}, true},
		{"carrier running", Status{Carrier: CarrierStatus{Running: true}}, true},
		{"runtime evidence", Status{RuntimeEvidenceAvailable: true}, true},
		{"cleanup failed", Status{ConnectionState: "cleanup_failed"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.status.CleanupUnconfirmed(); got != tc.want {
				t.Fatal("incorrect cleanup evidence", got)
			}
		})
	}
}
