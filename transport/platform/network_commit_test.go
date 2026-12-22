// SPDX-License-Identifier: Apache-2.0

// Original Chimera contribution.
package platform

import (
	"errors"
	"strings"
	"testing"
)

func TestNativeNetworkCommitReadbackRollback(t *testing.T) {
	readErr, undoErr := errors.New("readback fault"), errors.New("undo fault")
	for _, tc := range []struct {
		name       string
		read, undo error
	}{{"success", nil, nil}, {"mismatch", readErr, nil}, {"rollback uncertain", readErr, undoErr}} {
		t.Run(tc.name, func(t *testing.T) {
			reads, undos := 0, 0
			cleanup, err := confirmAppliedNetworkPlan(onceCleanup(func() error { undos++; return tc.undo }), nil, func() error { reads++; return tc.read })
			if tc.read == nil {
				if err != nil || cleanup == nil || undos != 0 {
					t.Fatal(err, undos)
				}
				if first, second := cleanup(), cleanup(); first != nil || second != nil || undos != 1 {
					t.Fatal(undos)
				}
			} else {
				var rb *RollbackError
				if cleanup != nil || !errors.Is(err, readErr) || !errors.Is(err, errNetworkPlanReadback) || errors.As(err, &rb) != (tc.undo != nil) || undos != 1 {
					t.Fatal(err, undos)
				}
				if tc.undo != nil && !errors.Is(err, undoErr) {
					t.Fatal(err)
				}
			}
			if reads != 1 {
				t.Fatal(reads)
			}
		})
	}
	if cleanup, err := confirmAppliedNetworkPlan(nil, readErr, func() error { t.Fatal("read after failed setup"); return nil }); cleanup != nil || !errors.Is(err, readErr) {
		t.Fatal(err)
	}
}

func TestWindowsNetworkReceiptsMustMatchOwnerIndex(t *testing.T) {
	for _, phase := range []string{"address", "route", "mtu"} {
		t.Run(phase, func(t *testing.T) {
			var undo []string
			cleanup, err := configureWindowsNetworkAtIndex(winPlan(), func(s string) (string, error) {
				switch {
				case strings.Contains(s, "New-NetIPAddress"):
					if phase == "address" {
						return "CREATED:99", nil
					}
					return "CREATED:42", nil
				case strings.Contains(s, "New-NetRoute"):
					if phase == "route" {
						return "CREATED:99", nil
					}
					return "CREATED:42", nil
				case strings.Contains(s, "Write-Output ('MTU:'"):
					return "MTU:99:1500", nil
				default:
					t.Fatal("unexpected mutation", s)
					return "", nil
				}
			}, func(s string) (string, error) { undo = append(undo, s); return "", nil }, 42)
			if cleanup != nil || err == nil {
				t.Fatal(err)
			}
			var rb *RollbackError
			if errors.As(err, &rb) != (phase != "mtu") {
				t.Fatal(err)
			}
			want := map[string]int{"address": 0, "route": 1, "mtu": 3}[phase]
			if len(undo) != want {
				t.Fatal(undo)
			}
			for _, s := range undo {
				if strings.Contains(s, "$index = 99") {
					t.Fatal(s)
				}
			}
		})
	}
}
