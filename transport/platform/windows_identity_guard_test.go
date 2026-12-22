// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package platform

import (
	"errors"
	"testing"
)

func TestWindowsNetworkIdentityGuardRetiresAcrossRunners(t *testing.T) {
	for _, phase := range []string{"before", "after", "undo"} {
		t.Run(phase, func(t *testing.T) {
			failure := errors.New("fixture replaced interface")
			valid := phase != "before"
			checks, calls := 0, 0
			verify := func() error {
				checks++
				if !valid {
					return failure
				}
				return nil
			}
			run := func(string) (string, error) {
				calls++
				if phase == "after" {
					valid = false
				}
				return "receipt", nil
			}
			setup, undo := guardWindowsNetworkRunners(verify, run, run)
			if phase == "undo" {
				if _, err := setup("setup"); err != nil {
					t.Fatal(err)
				}
				valid = false
				if _, err := undo("undo"); !errors.Is(err, failure) {
					t.Fatal(err)
				}
			} else if out, err := setup("setup"); out != "" || !errors.Is(err, failure) {
				t.Fatal(out, err)
			}
			valid = true
			oldChecks, oldCalls := checks, calls
			if _, err := undo("rollback"); !errors.Is(err, failure) {
				t.Fatal(err)
			}
			if _, err := setup("retry"); !errors.Is(err, failure) {
				t.Fatal(err)
			}
			if checks != oldChecks || calls != oldCalls {
				t.Fatal("retired identity reused")
			}
			want := 1
			if phase == "before" {
				want = 0
			}
			if calls != want {
				t.Fatal(calls, want)
			}
		})
	}
}
