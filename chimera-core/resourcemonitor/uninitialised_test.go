// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package resourcemonitor

import (
	"errors"
	"testing"
)

func TestUninitialisedMonitor(t *testing.T) {
	for _, tc := range []struct {
		name string
		m    *Monitor
	}{{"nil", nil}, {"zero", &Monitor{}}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Run("epoch", func(t *testing.T) {
				if err := tc.m.StartEpoch(1); !errors.Is(err, ErrPolicy) {
					t.Fatalf("got %v", err)
				}
			})
			t.Run("record", func(t *testing.T) {
				if err := tc.m.Record(Sample{Epoch: 1}); !errors.Is(err, ErrPolicy) {
					t.Fatalf("got %v", err)
				}
			})
			t.Run("snapshot", func(t *testing.T) {
				if _, err := tc.m.Snapshot(1, 0); !errors.Is(err, ErrPolicy) {
					t.Fatalf("got %v", err)
				}
			})
			t.Run("history", func(t *testing.T) {
				if len(tc.m.History()) != 0 {
					t.Fatal("unexpected history")
				}
			})
		})
	}
}
